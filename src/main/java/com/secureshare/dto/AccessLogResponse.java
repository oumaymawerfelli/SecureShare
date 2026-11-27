package com.secureshare.dto;

import java.time.LocalDateTime;

import com.secureshare.entity.AccessResult;
import com.secureshare.entity.LinkAccessLog;

public record AccessLogResponse(
        Long id,
        LocalDateTime accessedAt,
        String ipAddress,
        String userAgent,
        AccessResult result
) {
    public static AccessLogResponse from(LinkAccessLog l) {
        return new AccessLogResponse(
                l.getId(), l.getAccessedAt(), l.getIpAddress(),
                l.getUserAgent(), l.getResult());
    }
}