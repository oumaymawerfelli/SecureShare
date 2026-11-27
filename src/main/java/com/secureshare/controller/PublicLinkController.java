package com.secureshare.controller;

import java.net.URI;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.secureshare.dto.UnlockRequest;
import com.secureshare.service.SecureLinkService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/s")
public class PublicLinkController {

    private final SecureLinkService service;

    public PublicLinkController(SecureLinkService service) {
        this.service = service;
    }

    @GetMapping("/{token}")
    public ResponseEntity<Void> open(@PathVariable String token, HttpServletRequest request) {
        String url = service.access(token, null,
                request.getRemoteAddr(), request.getHeader("User-Agent"));
        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create(url))
                .build();
    }

    @PostMapping("/{token}")
    public Map<String, String> unlock(@PathVariable String token,
                                      @Valid @RequestBody UnlockRequest body,
                                      HttpServletRequest request) {
        return Map.of("originalUrl", service.access(token, body.password(),
                request.getRemoteAddr(), request.getHeader("User-Agent")));
    }
}