package com.scanner.controller;

import com.scanner.model.ScanStatus;
import com.scanner.model.ScanStats;
import com.scanner.model.ScanTask;
import com.scanner.model.ScanVerdict;
import com.scanner.queue.ScanQueueProducer;
import com.scanner.repository.ScanTaskRepository;
import com.scanner.service.PdfReportService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.DigestUtils;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/scans")
@CrossOrigin(origins = "*")
public class ScanController {

    @Autowired
    private ScanTaskRepository scanTaskRepository;

    @Autowired
    private ScanQueueProducer scanQueueProducer;

    @Autowired
    private PdfReportService pdfReportService;

    @Value("${app.upload-dir}")
    private String uploadDir;

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> createScanTask(@RequestParam("file") MultipartFile file) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body("Uploaded file is empty");
        }

        try {
            // Setup upload dir
            File dir = new File(uploadDir);
            if (!dir.exists()) {
                dir.mkdirs();
            }

            // Save file payload with randomized prefix to prevent collisions
            String rawName = file.getOriginalFilename();
            String safeName = UUID.randomUUID().toString() + "_" + (rawName != null ? rawName : "upload");
            Path targetPath = Paths.get(uploadDir).resolve(safeName);

            // Copy file stream
            try (InputStream is = file.getInputStream()) {
                Files.copy(is, targetPath, StandardCopyOption.REPLACE_EXISTING);
            }

            // Read MD5 and SHA-256
            MessageDigest md5Digest = MessageDigest.getInstance("MD5");
            MessageDigest sha256Digest = MessageDigest.getInstance("SHA-256");

            try (InputStream is = Files.newInputStream(targetPath)) {
                byte[] buffer = new byte[4096];
                int bytesRead;
                while ((bytesRead = is.read(buffer)) != -1) {
                    md5Digest.update(buffer, 0, bytesRead);
                    sha256Digest.update(buffer, 0, bytesRead);
                }
            }

            StringBuilder md5Builder = new StringBuilder();
            for (byte b : md5Digest.digest()) {
                md5Builder.append(String.format("%02x", b));
            }

            StringBuilder sha256Builder = new StringBuilder();
            for (byte b : sha256Digest.digest()) {
                sha256Builder.append(String.format("%02x", b));
            }

            // Create Entity
            ScanTask task = new ScanTask();
            task.setFileName(rawName);
            task.setFileSize(file.getSize());
            task.setFileType(file.getContentType());
            task.setMd5Hash(md5Builder.toString());
            task.setSha256Hash(sha256Builder.toString());
            task.setSavedPath(targetPath.toAbsolutePath().toString());
            task.setStatus(ScanStatus.PENDING);
            task.setVerdict(ScanVerdict.PENDING);

            scanTaskRepository.save(task);

            // Push ID to Queue Producer
            scanQueueProducer.queueScanTask(task.getId());

            return ResponseEntity.status(HttpStatus.ACCEPTED).body(task);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Upload and processing failed: " + e.getMessage());
        }
    }

    @GetMapping
    public ResponseEntity<List<ScanTask>> getAllScans() {
        return ResponseEntity.ok(scanTaskRepository.findAll());
    }

    @GetMapping("/{id}")
    public ResponseEntity<ScanTask> getScanDetails(@PathVariable Long id) {
        return scanTaskRepository.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/{id}/pdf")
    public ResponseEntity<byte[]> downloadPdfReport(@PathVariable Long id) {
        ScanTask task = scanTaskRepository.findById(id).orElse(null);
        if (task == null || task.getStatus() != ScanStatus.COMPLETED) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }

        try {
            byte[] reportPdf = pdfReportService.generatePdfReport(task);
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_PDF);
            headers.setContentDispositionFormData("attachment", "verdict_report_" + id + ".pdf");
            headers.setCacheControl("must-revalidate, post-check=0, pre-check=0");

            return new ResponseEntity<>(reportPdf, headers, HttpStatus.OK);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @GetMapping("/stats")
    public ResponseEntity<ScanStats> getDashboardStats() {
        List<ScanTask> allTasks = scanTaskRepository.findAll();
        ScanStats stats = new ScanStats();

        stats.setTotalScans(allTasks.size());
        stats.setCleanScans(allTasks.stream().filter(t -> t.getVerdict() == ScanVerdict.CLEAN).count());
        stats.setSuspiciousScans(allTasks.stream().filter(t -> t.getVerdict() == ScanVerdict.SUSPICIOUS).count());
        stats.setMaliciousScans(allTasks.stream().filter(t -> t.getVerdict() == ScanVerdict.MALICIOUS).count());
        stats.setPendingScans(allTasks.stream().filter(t -> t.getStatus() == ScanStatus.PENDING || t.getStatus() == ScanStatus.SCANNING).count());

        double avgRisk = allTasks.stream()
                .filter(t -> t.getStatus() == ScanStatus.COMPLETED)
                .mapToInt(ScanTask::getRiskScore)
                .average()
                .orElse(0.0);
        stats.setAverageRiskScore(Math.round(avgRisk * 10.0) / 10.0);

        return ResponseEntity.ok(stats);
    }
}
