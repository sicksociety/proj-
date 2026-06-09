package com.scanner.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "scan_tasks")
public class ScanTask {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String fileName;
    private Long fileSize;
    private String fileType;
    private String md5Hash;
    private String sha256Hash;
    private String savedPath;

    @Enumerated(EnumType.STRING)
    private ScanStatus status = ScanStatus.PENDING;

    @Enumerated(EnumType.STRING)
    private ScanVerdict verdict = ScanVerdict.PENDING;

    private Integer riskScore = 0;

    private LocalDateTime createdAt = LocalDateTime.now();
    private LocalDateTime completedAt;

    @Column(columnDefinition = "TEXT")
    private String staticScanLog;

    @Column(columnDefinition = "TEXT")
    private String dynamicScanLog;

    @Column(columnDefinition = "TEXT")
    private String yaraScanLog;

    // Getters and Setters

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getFileName() {
        return fileName;
    }

    public void setFileName(String fileName) {
        this.fileName = fileName;
    }

    public Long getFileSize() {
        return fileSize;
    }

    public void setFileSize(Long fileSize) {
        this.fileSize = fileSize;
    }

    public String getFileType() {
        return fileType;
    }

    public void setFileType(String fileType) {
        this.fileType = fileType;
    }

    public String getMd5Hash() {
        return md5Hash;
    }

    public void setMd5Hash(String md5Hash) {
        this.md5Hash = md5Hash;
    }

    public String getSha256Hash() {
        return sha256Hash;
    }

    public void setSha256Hash(String sha256Hash) {
        this.sha256Hash = sha256Hash;
    }

    public String getSavedPath() {
        return savedPath;
    }

    public void setSavedPath(String savedPath) {
        this.savedPath = savedPath;
    }

    public ScanStatus getStatus() {
        return status;
    }

    public void setStatus(ScanStatus status) {
        this.status = status;
    }

    public ScanVerdict getVerdict() {
        return verdict;
    }

    public void setVerdict(ScanVerdict verdict) {
        this.verdict = verdict;
    }

    public Integer getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(Integer riskScore) {
        this.riskScore = riskScore;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getCompletedAt() {
        return completedAt;
    }

    public void setCompletedAt(LocalDateTime completedAt) {
        this.completedAt = completedAt;
    }

    public String getStaticScanLog() {
        return staticScanLog;
    }

    public void setStaticScanLog(String staticScanLog) {
        this.staticScanLog = staticScanLog;
    }

    public String getDynamicScanLog() {
        return dynamicScanLog;
    }

    public void setDynamicScanLog(String dynamicScanLog) {
        this.dynamicScanLog = dynamicScanLog;
    }

    public String getYaraScanLog() {
        return yaraScanLog;
    }

    public void setYaraScanLog(String yaraScanLog) {
        this.yaraScanLog = yaraScanLog;
    }
}
