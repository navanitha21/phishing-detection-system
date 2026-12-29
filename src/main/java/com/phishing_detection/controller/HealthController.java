package com.phishing_detection.controller;

import java.net.URI;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.phishing_detection.entity.WebsiteScan;
import com.phishing_detection.repository.WebsiteScanRepository;

import org.springframework.web.bind.annotation.*;

@RestController
@CrossOrigin
public class HealthController {

    private final WebsiteScanRepository repository;

    public HealthController(WebsiteScanRepository repository) {
        this.repository = repository;
    }

    @GetMapping("/api/health")
    public String healthCheck() {
        return "Phishing Detection Backend is Working!";
    }

    @GetMapping("/api/stats")
    public Map<String, Long> getDashboardStats() {

        List<WebsiteScan> scans = repository.findAll();

        long totalScans = scans.size();

        long safeCount = scans.stream()
                .filter(scan -> "SAFE".equalsIgnoreCase(scan.getStatus()))
                .count();

        long suspiciousCount = scans.stream()
                .filter(scan -> "SUSPICIOUS".equalsIgnoreCase(scan.getStatus()))
                .count();

        Map<String, Long> stats = new HashMap<>();

        stats.put("totalScans", totalScans);
        stats.put("safeWebsites", safeCount);
        stats.put("suspiciousWebsites", suspiciousCount);

        return stats;
    }

    @PostMapping("/api/check")
    public Map<String, String> checkWebsite(
            @RequestBody Map<String, String> request) {

        Map<String, String> response = new HashMap<>();

        String url = request.get("url");

        if (url == null || url.trim().isEmpty()) {
            response.put("status", "ERROR");
            response.put("message", "Please enter a URL");
            return response;
        }

        try {
            url = url.trim();

            if (url.contains(" ")) {
                throw new IllegalArgumentException();
            }

            if (!url.matches("(?i)^https?://.*")) {
                url = "https://" + url;
            }

            URI uri = URI.create(url);

            String host = uri.getHost();

            if (host == null || host.isEmpty()) {
                throw new IllegalArgumentException();
            }

            String lowerUrl = url.toLowerCase();
            String lowerHost = host.toLowerCase();

            int riskScore = 0;

            // 1. Check HTTPS
            if (!"https".equalsIgnoreCase(uri.getScheme())) {
                riskScore++;
            }

            // 2. Check IPv4 address
            if (Pattern.matches(
                    "\\d{1,3}(\\.\\d{1,3}){3}", lowerHost)) {

                riskScore++;
            }

            // 3. Check IP address values
            if (Pattern.matches(
                    "\\d{1,3}(\\.\\d{1,3}){3}", lowerHost)) {

                String[] parts = lowerHost.split("\\.");

                for (String part : parts) {
                    if (Integer.parseInt(part) > 255) {
                        throw new IllegalArgumentException();
                    }
                }
            }

            // 4. Check suspicious URL characters
            if (uri.getRawUserInfo() != null
                    || lowerUrl.contains("%40")) {
                riskScore++;
            }

            // 5. Check punycode hostname
            if (lowerHost.startsWith("xn--")
                    || lowerHost.contains(".xn--")) {
                riskScore++;
            }

            // 6. Check suspicious keywords
            String[] suspiciousWords = {
                "verify-account",
                "login-secure",
                "account-verify",
                "update-password",
                "secure-login",
                "banking-verify",
                "confirm-account",
                "password-reset"
            };

            for (String word : suspiciousWords) {
                if (lowerUrl.contains(word)) {
                    riskScore++;
                    break;
                }
            }

            // 7. Check excessive subdomains
            String[] domainParts = lowerHost.split("\\.");

            if (domainParts.length > 4) {
                riskScore++;
            }

            // 8. Check URL shorteners
            String[] shorteners = {
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "is.gd",
                "cutt.ly",
                "rebrand.ly",
                "ow.ly"
            };

            for (String shortener : shorteners) {
                if (lowerHost.equals(shortener)
                        || lowerHost.endsWith("." + shortener)) {
                    riskScore++;
                    break;
                }
            }

            String status;
            String message;

            // Simple heuristic classification
            if (riskScore >= 2) {
                status = "SUSPICIOUS";
                message = "Warning! This URL has multiple suspicious characteristics.";
            } else {
                status = "SAFE";
                message = "No obvious suspicious characteristics detected.";
            }

            // Save scan history
            WebsiteScan scan = new WebsiteScan();

            scan.setUrl(url);
            scan.setStatus(status);
            scan.setMessage(message);
            scan.setScanTime(LocalDateTime.now());

            repository.save(scan);

            response.put("status", status);
            response.put("message", message);

        } catch (Exception e) {

            response.put("status", "ERROR");
            response.put("message",
                    "Invalid URL. Please enter a valid website URL.");
        }

        return response;
    }

    // Display scan history
    @GetMapping("/api/history")
    public List<WebsiteScan> getScanHistory() {
        return repository.findAll();
    }

    // Delete all history
    @DeleteMapping("/api/history")
    public Map<String, String> deleteAllHistory() {

        repository.deleteAll();

        Map<String, String> response = new HashMap<>();

        response.put("status", "SUCCESS");
        response.put("message",
                "All scan history deleted successfully");

        return response;
    }

    // Delete individual history
    @DeleteMapping("/api/history/{id}")
    public Map<String, String> deleteHistory(
            @PathVariable Long id) {

        Map<String, String> response = new HashMap<>();

        if (!repository.existsById(id)) {
            response.put("status", "ERROR");
            response.put("message", "Scan record not found");
            return response;
        }

        repository.deleteById(id);

        response.put("status", "SUCCESS");
        response.put("message",
                "Scan history deleted successfully");

        return response;
    }
}