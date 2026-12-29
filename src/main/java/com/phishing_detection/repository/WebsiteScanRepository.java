package com.phishing_detection.repository;

import com.phishing_detection.entity.WebsiteScan;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WebsiteScanRepository
        extends JpaRepository<WebsiteScan, Long> {

    long countByStatus(String status);

}