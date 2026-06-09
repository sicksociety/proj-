package com.scanner.model;

public class ScanStats {
    private long totalScans;
    private long cleanScans;
    private long suspiciousScans;
    private long maliciousScans;
    private long pendingScans;
    private double averageRiskScore;

    public long getTotalScans() {
        return totalScans;
    }

    public void setTotalScans(long totalScans) {
        this.totalScans = totalScans;
    }

    public long getCleanScans() {
        return cleanScans;
    }

    public void setCleanScans(long cleanScans) {
        this.cleanScans = cleanScans;
    }

    public long getSuspiciousScans() {
        return suspiciousScans;
    }

    public void setSuspiciousScans(long suspiciousScans) {
        this.suspiciousScans = suspiciousScans;
    }

    public long getMaliciousScans() {
        return maliciousScans;
    }

    public void setMaliciousScans(long maliciousScans) {
        this.maliciousScans = maliciousScans;
    }

    public long getPendingScans() {
        return pendingScans;
    }

    public void setPendingScans(long pendingScans) {
        this.pendingScans = pendingScans;
    }

    public double getAverageRiskScore() {
        return averageRiskScore;
    }

    public void setAverageRiskScore(double averageRiskScore) {
        this.averageRiskScore = averageRiskScore;
    }
}
