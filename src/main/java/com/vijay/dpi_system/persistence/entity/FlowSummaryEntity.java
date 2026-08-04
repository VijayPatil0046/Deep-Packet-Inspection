package com.vijay.dpi_system.persistence.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity representing flow summary records stored in PostgreSQL.
 *
 * Persists 5-tuple, protocol, extracted SNI, deep classification,
 * packet count, byte count, start time (firstSeen), and end time (lastSeen).
 */
@Entity
@Table(name = "dpi_flow_summaries")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class FlowSummaryEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true)
    private String flowKey;

    private String srcIp;
    private Integer srcPort;
    private String dstIp;
    private Integer dstPort;
    private String protocol;
    private String sni;
    private String classifiedProtocol;

    private Long packetCount;
    private Long byteCount;

    private LocalDateTime firstSeen;
    private LocalDateTime lastSeen;

    private Boolean active;
}
