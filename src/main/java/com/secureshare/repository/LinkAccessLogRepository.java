
package com.secureshare.repository;

import java.util.List;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import com.secureshare.entity.AccessResult;
import com.secureshare.entity.LinkAccessLog;
import com.secureshare.entity.SecureLink;

public interface LinkAccessLogRepository
        extends JpaRepository<LinkAccessLog, Long> {

    List<LinkAccessLog> findByLinkOrderByAccessedAtDescIdDesc(
            SecureLink link, Pageable pageable);

    List<LinkAccessLog> findByLinkAndResultOrderByAccessedAtDescIdDesc(
            SecureLink link, AccessResult result, Pageable pageable);
}
