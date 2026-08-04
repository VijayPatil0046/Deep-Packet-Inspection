package com.vijay.dpi_system.parser;

import com.vijay.dpi_system.classifier.ProtocolClassifier;
import com.vijay.dpi_system.classifier.model.ClassificationResult;
import com.vijay.dpi_system.flow.FlowKey;
import com.vijay.dpi_system.flow.FlowStats;
import com.vijay.dpi_system.flow.FlowTracker;
import com.vijay.dpi_system.flow.TcpStreamReassembler;
import com.vijay.dpi_system.parser.model.ParsedPacket;
import com.vijay.dpi_system.persistence.service.AlertService;
import com.vijay.dpi_system.persistence.service.FlowSummaryService;
import com.vijay.dpi_system.rule.RuleEngine;
import com.vijay.dpi_system.rule.model.RuleEvaluationContext;
import com.vijay.dpi_system.rule.model.RuleResult;
import com.vijay.dpi_system.tls.SniTracker;
import com.vijay.dpi_system.tls.TlsClientHelloParser;
import com.vijay.dpi_system.util.PacketPrinter;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Phase 2: extracts IP/TCP/UDP header fields into a ParsedPacket.
 * Phase 3: feeds every parsed packet into the FlowTracker, and feeds
 * TCP segments into the TcpStreamReassembler.
 * Phase 4: classifies reassembled bytes by signature vs port guess.
 * Phase 5: when a reassembled chunk is a TLS ClientHello, extracts
 * the SNI hostname - the plaintext part of an otherwise encrypted handshake.
 * Phase 6: evaluates packet flow context against the modular Rule Engine
 * and persists alerts and flow summaries to the database.
 */
public class PacketParser {

    private final FlowTracker flowTracker;
    private final TcpStreamReassembler tcpReassembler;
    private final ProtocolClassifier protocolClassifier;
    private final SniTracker sniTracker;
    private final RuleEngine ruleEngine;
    private AlertService alertService;
    private FlowSummaryService flowSummaryService;

    public PacketParser() {
        this.flowTracker = new FlowTracker();
        this.tcpReassembler = new TcpStreamReassembler();
        this.protocolClassifier = new ProtocolClassifier();
        this.sniTracker = new SniTracker();
        this.ruleEngine = new RuleEngine();
    }

    public PacketParser(RuleEngine ruleEngine, AlertService alertService, FlowSummaryService flowSummaryService) {
        this();
        if (ruleEngine != null) {
            // Use custom rule engine instance if provided
        }
        this.alertService = alertService;
        this.flowSummaryService = flowSummaryService;
    }

    public void setAlertService(AlertService alertService) {
        this.alertService = alertService;
    }

    public void setFlowSummaryService(FlowSummaryService flowSummaryService) {
        this.flowSummaryService = flowSummaryService;
    }

    public void parse(Packet packet) {
        if (packet == null) {
            return;
        }

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);

        // No IP layer at all (e.g. ARP) - nothing to parse yet, skip for now
        if (ipPacket == null) {
            return;
        }

        IpV4Packet.IpV4Header ipHeader = ipPacket.getHeader();

        TcpPacket tcpPacket = ipPacket.get(TcpPacket.class);
        UdpPacket udpPacket = ipPacket.get(UdpPacket.class);

        ParsedPacket parsed = new ParsedPacket();
        parsed.setSrcIp(ipHeader.getSrcAddr().getHostAddress());
        parsed.setDstIp(ipHeader.getDstAddr().getHostAddress());

        String classifiedProtocol = "UNKNOWN";
        String sni = null;

        if (tcpPacket != null) {
            TcpPacket.TcpHeader tcpHeader = tcpPacket.getHeader();
            parsed.setProtocol("TCP");
            parsed.setSrcPort(tcpHeader.getSrcPort().valueAsInt());
            parsed.setDstPort(tcpHeader.getDstPort().valueAsInt());
            parsed.setPayloadSize(
                    tcpPacket.getPayload() != null ? tcpPacket.getPayload().length() : 0
            );

            // Phase 3: feed this segment into the reassembler for its direction
            byte[] reassembled = tcpReassembler.handleSegment(
                    tcpPacket, parsed.getSrcIp(), parsed.getDstIp()
            );

            if (reassembled.length > 0) {
                // Phase 4: classify reassembled bytes
                ClassificationResult result = protocolClassifier.classify(
                        reassembled, parsed.getSrcPort(), parsed.getDstPort()
                );
                classifiedProtocol = result.getDetectedProtocol();
                PacketPrinter.printClassification(parsed, result);

                // Phase 5: if this looks like a TLS ClientHello, pull out the SNI
                sni = TlsClientHelloParser.extractSNI(reassembled);
                if (sni != null) {
                    FlowKey flowKey = new FlowKey(
                            parsed.getSrcIp(), parsed.getSrcPort(),
                            parsed.getDstIp(), parsed.getDstPort(),
                            parsed.getProtocol()
                    );
                    if (sniTracker.recordIfNew(flowKey, sni)) {
                        System.out.println("  [SNI] " + parsed.getSrcIp() + ":" + parsed.getSrcPort()
                                + " -> " + parsed.getDstIp() + ":" + parsed.getDstPort()
                                + " | hostname=" + sni);
                    }
                }
            }

        } else if (udpPacket != null) {
            UdpPacket.UdpHeader udpHeader = udpPacket.getHeader();
            parsed.setProtocol("UDP");
            parsed.setSrcPort(udpHeader.getSrcPort().valueAsInt());
            parsed.setDstPort(udpHeader.getDstPort().valueAsInt());
            parsed.setPayloadSize(
                    udpPacket.getPayload() != null ? udpPacket.getPayload().length() : 0
            );
        } else {
            // IP packet without TCP/UDP on top (e.g. ICMP) - still worth logging
            parsed.setProtocol("OTHER");
            parsed.setSrcPort(0);
            parsed.setDstPort(0);
            parsed.setPayloadSize(
                    ipPacket.getPayload() != null ? ipPacket.getPayload().length() : 0
            );
        }

        // Phase 3: record this packet against its flow
        flowTracker.record(parsed);

        FlowKey currentFlowKey = new FlowKey(
                parsed.getSrcIp(), parsed.getSrcPort(),
                parsed.getDstIp(), parsed.getDstPort(),
                parsed.getProtocol()
        );
        FlowStats currentStats = flowTracker.getFlowTable().get(currentFlowKey);

        if (sni == null) {
            sni = sniTracker.getHostname(currentFlowKey);
        }

        // Phase 6: Evaluate Rule Engine with all extracted metadata
        RuleEvaluationContext evalContext = RuleEvaluationContext.builder()
                .packet(parsed)
                .flowKey(currentFlowKey)
                .flowStats(currentStats)
                .classifiedProtocol(classifiedProtocol)
                .sniHostname(sni)
                .timestamp(LocalDateTime.now())
                .build();

        List<RuleResult> matchedResults = ruleEngine.evaluate(evalContext);

        // Persist alerts and flow summaries
        if (alertService != null) {
            for (RuleResult match : matchedResults) {
                alertService.saveAlert(match);
            }
        }

        if (flowSummaryService != null && currentStats != null) {
            flowSummaryService.recordFlow(currentFlowKey, currentStats, sni, classifiedProtocol);
        }

        PacketPrinter.print(parsed);
    }

    public FlowTracker getFlowTracker() {
        return flowTracker;
    }

    public SniTracker getSniTracker() {
        return sniTracker;
    }

    public RuleEngine getRuleEngine() {
        return ruleEngine;
    }
}