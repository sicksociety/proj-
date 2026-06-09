package com.scanner.service;

import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import com.scanner.model.ScanTask;
import com.scanner.model.ScanVerdict;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.awt.Color;
import java.time.format.DateTimeFormatter;

@Service
public class PdfReportService {

    public byte[] generatePdfReport(ScanTask task) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Document document = new Document(PageSize.A4, 36, 36, 54, 36);
        PdfWriter.getInstance(document, out);

        document.open();

        // Title and Header
        Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 22, Color.DARK_GRAY);
        Paragraph title = new Paragraph("SECURITY AUDIT VERDICT REPORT", titleFont);
        title.setAlignment(Element.ALIGN_CENTER);
        title.setSpacingAfter(20);
        document.add(title);

        // Verdict Banner Color selection
        Color bannerColor = Color.GREEN;
        String verdictText = "CLEAN";
        Color textColor = Color.WHITE;

        if (task.getVerdict() == ScanVerdict.MALICIOUS) {
            bannerColor = new Color(200, 30, 30);
            verdictText = "MALICIOUS";
        } else if (task.getVerdict() == ScanVerdict.SUSPICIOUS) {
            bannerColor = new Color(230, 120, 20);
            verdictText = "SUSPICIOUS";
        }

        PdfPTable bannerTable = new PdfPTable(1);
        bannerTable.setWidthPercentage(100);
        bannerTable.setSpacingAfter(20);

        PdfPCell cell = new PdfPCell(new Phrase("VERDICT: " + verdictText + " (Score: " + task.getRiskScore() + "/100)", 
                FontFactory.getFont(FontFactory.HELVETICA_BOLD, 16, textColor)));
        cell.setBackgroundColor(bannerColor);
        cell.setHorizontalAlignment(Element.ALIGN_CENTER);
        cell.setVerticalAlignment(Element.ALIGN_MIDDLE);
        cell.setPadding(12);
        cell.setBorder(0);
        bannerTable.addCell(cell);
        document.add(bannerTable);

        // Metadata section
        Font sectionFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, Color.BLACK);
        Paragraph metaTitle = new Paragraph("File Metadata", sectionFont);
        metaTitle.setSpacingAfter(10);
        document.add(metaTitle);

        PdfPTable metaTable = new PdfPTable(2);
        metaTable.setWidthPercentage(100);
        metaTable.setSpacingAfter(20);
        metaTable.setWidths(new float[]{30, 70});

        addMetaRow(metaTable, "File Name", task.getFileName());
        addMetaRow(metaTable, "File Size", formatSize(task.getFileSize()));
        addMetaRow(metaTable, "MIME Type", task.getFileType());
        addMetaRow(metaTable, "MD5 Hash", task.getMd5Hash());
        addMetaRow(metaTable, "SHA-256 Hash", task.getSha256Hash());
        addMetaRow(metaTable, "Scanned At", task.getCreatedAt().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
        
        document.add(metaTable);

        // Detail Scans sections
        document.add(new Paragraph("Analysis Breakdown", sectionFont));
        document.add(Chunk.NEWLINE);

        Font labelFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 11, Color.BLACK);
        Font valFont = FontFactory.getFont(FontFactory.HELVETICA, 10, Color.DARK_GRAY);

        // 1. Static Scan
        Paragraph staticHeader = new Paragraph("1. Static Analysis Details", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, Color.BLUE));
        staticHeader.setSpacingAfter(5);
        document.add(staticHeader);
        Paragraph staticContent = new Paragraph(task.getStaticScanLog() != null ? task.getStaticScanLog() : "No details recorded.", valFont);
        staticContent.setSpacingAfter(15);
        document.add(staticContent);

        // 2. Yara Scan
        Paragraph yaraHeader = new Paragraph("2. YARA Signature Matching", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, Color.BLUE));
        yaraHeader.setSpacingAfter(5);
        document.add(yaraHeader);
        Paragraph yaraContent = new Paragraph(task.getYaraScanLog() != null ? task.getYaraScanLog() : "No details recorded.", valFont);
        yaraContent.setSpacingAfter(15);
        document.add(yaraContent);

        // 3. Dynamic Scan
        Paragraph dynamicHeader = new Paragraph("3. Sandboxed Dynamic Tracing (strace)", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, Color.BLUE));
        dynamicHeader.setSpacingAfter(5);
        document.add(dynamicHeader);
        Paragraph dynamicContent = new Paragraph(task.getDynamicScanLog() != null ? task.getDynamicScanLog() : "No details recorded.", valFont);
        dynamicContent.setSpacingAfter(15);
        document.add(dynamicContent);

        document.close();
        return out.toByteArray();
    }

    private void addMetaRow(PdfPTable table, String key, String val) {
        Font keyFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, Color.BLACK);
        Font valFont = FontFactory.getFont(FontFactory.COURIER, 10, Color.DARK_GRAY);

        PdfPCell cellKey = new PdfPCell(new Phrase(key, keyFont));
        cellKey.setPadding(6);
        cellKey.setBackgroundColor(new Color(240, 240, 240));

        PdfPCell cellVal = new PdfPCell(new Phrase(val != null ? val : "N/A", valFont));
        cellVal.setPadding(6);

        table.addCell(cellKey);
        table.addCell(cellVal);
    }

    private String formatSize(Long bytes) {
        if (bytes == null) return "N/A";
        if (bytes < 1024) return bytes + " B";
        int exp = (int) (Math.log(bytes) / Math.log(1024));
        char pre = "KMGTPE".charAt(exp - 1);
        return String.format("%.2f %sB", bytes / Math.pow(1024, exp), pre);
    }
}
