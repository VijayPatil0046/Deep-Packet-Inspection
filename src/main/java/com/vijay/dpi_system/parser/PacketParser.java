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
 * Phase 5: extracts SNI hostname using dual-pass inspection on both reassembled
 * TCP streams and raw segment payloads.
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

            byte[] rawPayload = (tcpPacket.getPayload() != null) ? tcpPacket.getPayload().getRawData() : new byte[0];

            // Reassemble TCP segment
            byte[] reassembled = tcpReassembler.handleSegment(
                    tcpPacket, parsed.getSrcIp(), parsed.getDstIp()
            );

            byte[] bytesToInspect = (reassembled != null && reassembled.length > 0) ? reassembled : rawPayload;

            if (bytesToInspect.length > 0) {
                // Classify payload
                ClassificationResult result = protocolClassifier.classify(
                        bytesToInspect, parsed.getSrcPort(), parsed.getDstPort()
                );
                classifiedProtocol = result.getDetectedProtocol();
                PacketPrinter.printClassification(parsed, result);

                // Try SNI extraction from primary bytes (reassembled or raw)
                sni = TlsClientHelloParser.extractSNI(bytesToInspect);

                // Fallback: If reassembled was empty or didn't yield SNI, try raw payload directly
                if (sni == null && rawPayload.length > 0 && bytesToInspect != rawPayload) {
                    sni = TlsClientHelloParser.extractSNI(rawPayload);
                }

                if (sni != null) {
                    FlowKey flowKey = new FlowKey(
                            parsed.getSrcIp(), parsed.getSrcPort(),
                            parsed.getDstIp(), parsed.getDstPort(),
                            parsed.getProtocol()
                    );
                    if (sniTracker.recordIfNew(flowKey, sni)) {
                        System.out.println("  [SNI EXTRACTED] " + parsed.getSrcIp() + ":" + parsed.getSrcPort()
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
            parsed.setProtocol("OTHER");
            parsed.setSrcPort(0);
            parsed.setDstPort(0);
            parsed.setPayloadSize(
                    ipPacket.getPayload() != null ? ipPacket.getPayload().length() : 0
            );
        }

        // Record flow stats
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

        // Evaluate Rule Engine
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