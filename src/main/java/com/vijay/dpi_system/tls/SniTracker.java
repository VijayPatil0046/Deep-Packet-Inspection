package com.vijay.dpi_system.tls;

import com.vijay.dpi_system.flow.FlowKey;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Remembers the SNI hostname extracted for each flow, keyed by the
 * same FlowKey used by FlowTracker. A ClientHello only appears once
 * per connection, so once a flow's SNI is recorded there's no need
 * to keep re-parsing every subsequent packet on that flow.
 */
public class SniTracker {

    private final Map<FlowKey, String> sniByFlow = new ConcurrentHashMap<>();

    /**
     * Records the SNI hostname for a flow if not already recorded.
     * Returns true if this call newly recorded it (i.e. first time
     * seeing SNI for this flow) - useful so the caller only logs once.
     */
    public boolean recordIfNew(FlowKey key, String hostname) {
        if (sniByFlow.containsKey(key)) {
            return false;
        }
        sniByFlow.put(key, hostname);
        return true;
    }

    public String getHostname(FlowKey key) {
        return sniByFlow.get(key);
    }

    public Map<FlowKey, String> getAll() {
        return sniByFlow;
    }
}