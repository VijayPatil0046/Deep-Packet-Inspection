package com.vijay.dpi_system.persistence.service;

import com.vijay.dpi_system.flow.FlowKey;
import com.vijay.dpi_system.flow.FlowStats;
import com.vijay.dpi_system.persistence.entity.FlowSummaryEntity;
import com.vijay.dpi_system.persistence.repository.FlowSummaryRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Service managing flow summary persistence and database synchronization.
 *
 * Periodically or reactively persists 5-tuple flow snapshots into PostgreSQL.
 */
@Service
public class FlowSummaryService {

    private final FlowSummaryRepository flowSummaryRepository;
    private final Map<String, FlowSummaryEntity> memoryFlowCache = new ConcurrentHashMap<>();

    public FlowSummaryService(FlowSummaryRepository flowSummaryRepository) {
        this.flowSummaryRepository = flowSummaryRepository;
    }

    /**
     * Updates or inserts a flow summary record.
     *
     * @param key                Flow 5-tuple key
     * @param stats              Current flow statistics
     * @param sni                Extracted SNI hostname (if available)
     * @param classifiedProtocol Classified application protocol
     */
    public void recordFlow(FlowKey key, FlowStats stats, String sni, String classifiedProtocol) {
        if (key == null || stats == null) return;

        String keyStr = key.toString();
        FlowSummaryEntity entity = memoryFlowCache.computeIfAbsent(keyStr, k -> FlowSummaryEntity.builder()
                .flowKey(keyStr)
                .srcIp(key.getIpA())
                .srcPort(key.getPortA())
                .dstIp(key.getIpB())
                .dstPort(key.getPortB())
                .protocol(key.getProtocol())
                .firstSeen(stats.getFirstSeen())
                .active(true)
                .build());

        entity.setPacketCount(stats.getPacketCount());
        entity.setByteCount(stats.getByteCount());
        entity.setLastSeen(stats.getLastSeen());
        if (sni != null && !sni.isEmpty()) {
            entity.setSni(sni);
        }
        if (classifiedProtocol != null && !classifiedProtocol.isEmpty()) {
            entity.setClassifiedProtocol(classifiedProtocol);
        }

        // Try persisting to DB
        try {
            if (flowSummaryRepository != null) {
                Optional<FlowSummaryEntity> existing = flowSummaryRepository.findByFlowKey(keyStr);
                if (existing.isPresent()) {
                    FlowSummaryEntity dbEntity = existing.get();
                    dbEntity.setPacketCount(stats.getPacketCount());
                    dbEntity.setByteCount(stats.getByteCount());
                    dbEntity.setLastSeen(stats.getLastSeen());
                    if (sni != null) dbEntity.setSni(sni);
                    if (classifiedProtocol != null) dbEntity.setClassifiedProtocol(classifiedProtocol);
                    flowSummaryRepository.save(dbEntity);
                } else {
                    flowSummaryRepository.save(entity);
                }
            }
        } catch (Exception e) {
            // Log quietly if DB is offline during local test execution
        }
    }

    /**
     * Returns recent historical flow summaries.
     */
    public List<FlowSummaryEntity> getRecentFlows() {
        try {
            if (flowSummaryRepository != null) {
                List<FlowSummaryEntity> dbFlows = flowSummaryRepository.findTop50ByOrderByLastSeenDesc();
                if (!dbFlows.isEmpty()) {
                    return dbFlows;
                }
            }
        } catch (Exception e) {
            // Fallback to in-memory cache
        }
        return new ArrayList<>(memoryFlowCache.values());
    }
}
