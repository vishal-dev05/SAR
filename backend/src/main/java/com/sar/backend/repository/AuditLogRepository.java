package com.sar.backend.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.sar.backend.entity.AuditLog;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {
    List<AuditLog> findAllByOrderByCreatedAtDesc();
}