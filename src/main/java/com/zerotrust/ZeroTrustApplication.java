package com.zerotrust;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ZeroTrustApplication {
    public static void main(String[] args) {
        SpringApplication.run(ZeroTrustApplication.class, args);
        System.out.println("\n╔══════════════════════════════════════════════╗");
        System.out.println("║   Zero Trust Secure Enterprise Network        ║");
        System.out.println("║   Running at: http://localhost:8080            ║");
        System.out.println("╚══════════════════════════════════════════════╝\n");
    }
}
