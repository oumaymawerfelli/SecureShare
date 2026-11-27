package com.secureshare.dto;

import com.secureshare.entity.LinkStatus;
import com.secureshare.entity.SecureLink;
import java.time.LocalDateTime;

public record LinkResponse(
        Long id,
        String token,
        String originalUrl,
        boolean passwordProtected,
        LocalDateTime expiresAt,
        Integer maxAccesses,
        Integer accessCount,
        LinkStatus status,
        LocalDateTime createdAt
) {
    //This method converts: SecureLink entity to LinkResponse DTO
    //The l is simply the SecureLink object passed to the method.
    public static LinkResponse from(SecureLink l) {
        return new LinkResponse(
            //Take the ID from SecureLink:
                l.getId(), l.getToken(), l.getOriginalUrl(),
                //So you're converting:passwordHash into a simple:passwordProtected = true/false

                l.getPasswordHash() != null,
                l.getExpiresAt(), l.getMaxAccesses(),
                l.getAccessCount(), l.getStatus(), l.getCreatedAt());
    }
}