package com.secureshare.repository;
import java.time.LocalDateTime;
import java.util.List;
import com.secureshare.entity.User;

import com.secureshare.entity.SecureLink;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface SecureLinkRepository extends JpaRepository<SecureLink, Long> {

    Optional<SecureLink> findByToken(String token);

    boolean existsByToken(String token);
    List<SecureLink> findByCreatedByAndDeletedAtIsNullOrderByCreatedAtDesc(User createdBy);
      Optional<SecureLink> findByIdAndCreatedByAndDeletedAtIsNull(
        Long id, User createdBy);
    @Modifying
   @Query("""
       UPDATE SecureLink l
       SET l.accessCount = l.accessCount + 1, l.updatedAt = :now
       WHERE l.id = :id
         AND l.status = com.secureshare.entity.LinkStatus.ACTIVE
         AND l.deletedAt IS NULL
         AND (l.expiresAt IS NULL OR l.expiresAt > :now)
         AND (l.maxAccesses IS NULL OR l.accessCount < l.maxAccesses)
       """)
   int registerAccess(@Param("id") Long id, @Param("now") LocalDateTime now);
}