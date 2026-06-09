package com.scanner.repository;

import com.scanner.model.ScanTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ScanTaskRepository extends JpaRepository<ScanTask, Long> {
}
