package com.vijay.dpi_system;

import com.vijay.dpi_system.capture.PacketCaptureService;
import com.vijay.dpi_system.flow.FlowTracker;
import com.vijay.dpi_system.parser.PacketParser;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.util.Timer;
import java.util.TimerTask;

@SpringBootApplication
@EnableScheduling
public class DpiSystemApplication {

    public static void main(String[] args) throws Exception {
        ConfigurableApplicationContext context = SpringApplication.run(DpiSystemApplication.class, args);

        PacketCaptureService captureService = context.getBean(PacketCaptureService.class);
        captureService.listInterfaces();

        // Auto-select best active internet interface or read -Ddpi.interface=N
        int defaultIndex = captureService.findBestDefaultInterfaceIndex();
        String sysProp = System.getProperty("dpi.interface");
        final int targetIndex;
        if (sysProp != null && !sysProp.isEmpty()) {
            int parsed = defaultIndex;
            try {
                parsed = Integer.parseInt(sysProp.trim());
            } catch (Exception e) {
                System.err.println("Invalid -Ddpi.interface property: " + sysProp + ", using auto-detected index " + defaultIndex);
            }
            targetIndex = parsed;
        } else {
            targetIndex = defaultIndex;
        }

        System.out.println(">>> AUTO-SELECTED CAPTURE INTERFACE INDEX: [" + targetIndex + "]");

        PacketParser packetParser = captureService.getPacketParser();
        FlowTracker flowTracker = packetParser.getFlowTracker();

        // Run capture on daemon thread so Spring main loop stays responsive
        Thread captureThread = new Thread(() -> {
            try {
                captureService.startCaptureByIndex(targetIndex, -1);
            } catch (Exception e) {
                System.err.println("[CaptureThread] Failed to capture on interface [" + targetIndex + "]: " + e.getMessage());
            }
        });
        captureThread.setDaemon(true);
        captureThread.start();

        // Print flow table snapshot every 10 seconds, and expire idle flows
        Timer timer = new Timer(true);
        timer.scheduleAtFixedRate(new TimerTask() {
            @Override
            public void run() {
                flowTracker.expireIdleFlows();
                flowTracker.printSnapshot();
            }
        }, 10000, 10000);
    }
}