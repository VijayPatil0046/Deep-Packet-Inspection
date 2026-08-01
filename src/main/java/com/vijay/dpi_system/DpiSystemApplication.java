package com.vijay.dpi_system;

import com.vijay.dpi_system.capture.PacketCaptureService;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class DpiSystemApplication {

    public static void main(String[] args) throws Exception {
        SpringApplication.run(DpiSystemApplication.class, args);

        PacketCaptureService captureService = new PacketCaptureService();
        captureService.listInterfaces();
        captureService.startCaptureByIndex(0, -1);
    }
}