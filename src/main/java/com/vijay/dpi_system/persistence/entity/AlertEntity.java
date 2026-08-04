package com.vijay.dpi_system.persistence.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity representing rule alert records stored in PostgreSQL.
 *
 * Persists rule name, severity, action, matched condition, flow 5-tuple,
 * extracted SNI, protocol, and alert timestamp.
 */
@Entity
@Table(name = "dpi_alerts")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AlertEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String ruleId;
    private String ruleName;
    private String severity;
    private String action;

    @Column(length = 1000)
    private String matchedCondition;

    private String flowKey;
    private String srcIp;
    private Integer srcPort;
    private String dstIp;
    private Integer dstPort;
    private String protocol;
    private String sni;
    private String classifiedProtocol;

    private LocalDateTime timestamp;
}
