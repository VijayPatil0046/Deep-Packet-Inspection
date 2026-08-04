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

        // PacketParser owns the FlowTracker internally - grab a reference
        // to it so we can print snapshots from outside the capture loop.
        PacketParser packetParser = captureService.getPacketParser();
        FlowTracker flowTracker = packetParser.getFlowTracker();

        // Run capture on its own thread so it doesn't block Spring's main thread
        Thread captureThread = new Thread(() -> {
            try {
                captureService.startCaptureByIndex(3, -1); // replace 3 with your adapter's index
            } catch (Exception e) {
                System.out.println("[CaptureThread] Interface 3 not captured (offline or invalid index): " + e.getMessage());
            }
        });
        captureThread.setDaemon(true);
        captureThread.start();

        // Print a flow table snapshot every 10 seconds, and expire idle flows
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