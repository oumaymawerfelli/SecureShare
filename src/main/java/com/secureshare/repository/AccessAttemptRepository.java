package com.secureshare.repository;

import com.secureshare.entity.AccessAttempt;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AccessAttemptRepository extends JpaRepository<AccessAttempt, Long> {
}