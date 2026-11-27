package com.secureshare.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.secureshare.dto.AccessLogResponse;
import com.secureshare.dto.CreateLinkRequest;
import com.secureshare.dto.LinkResponse;
import com.secureshare.dto.UpdateLinkRequest;
import com.secureshare.service.SecureLinkService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/links")
public class SecureLinkController {

    private final SecureLinkService service;

    public SecureLinkController(SecureLinkService service) {
        this.service = service;
    }

    @PostMapping
    public ResponseEntity<LinkResponse> create(
            @Valid @RequestBody CreateLinkRequest request,
            Authentication authentication) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(service.create(authentication.getName(), request));
    }

    @GetMapping
    public List<LinkResponse> listMine(Authentication authentication) {
        return service.listMine(authentication.getName());
    }

    @GetMapping("/{id}")
    public LinkResponse getMine(@PathVariable Long id, Authentication authentication) {
        return service.getMine(id, authentication.getName());
    }

    @PutMapping("/{id}")
    public LinkResponse update(
            @PathVariable Long id,
            @Valid @RequestBody UpdateLinkRequest request,
            Authentication authentication) {
        return service.update(id, authentication.getName(), request);
    }

    @PatchMapping("/{id}/disable")
    public LinkResponse disable(@PathVariable Long id, Authentication authentication) {
        return service.disable(id, authentication.getName());
    }

    @PatchMapping("/{id}/enable")
    public LinkResponse enable(@PathVariable Long id, Authentication authentication) {
        return service.enable(id, authentication.getName());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id, Authentication authentication) {
        service.delete(id, authentication.getName());
        return ResponseEntity.noContent().build();
    }

    // Access journal of one link (owner only)
    @GetMapping("/{id}/logs")
    public List<AccessLogResponse> logs(
            @PathVariable Long id,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            Authentication authentication) {
        return service.getLogs(id, authentication.getName(), page, size);
    }
}