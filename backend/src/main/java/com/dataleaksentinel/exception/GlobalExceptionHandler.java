package com.dataleaksentinel.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger logger =
            LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDenied(
            AccessDeniedException ex,
            WebRequest request) {

        logger.warn("Access denied for request: {}",
                request.getDescription(false));

        return buildResponse(
                HttpStatus.FORBIDDEN,
                "Forbidden",
                "You do not have permission to access this resource.",
                request
        );
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidationErrors(
            MethodArgumentNotValidException ex,
            WebRequest request) {

        logger.warn("Request validation failed: {}",
                ex.getBindingResult().getFieldErrors());

        return buildResponse(
                HttpStatus.BAD_REQUEST,
                "Validation Failed",
                ex.getBindingResult().getFieldErrors()
                        .stream()
                        .map(error -> error.getField()
                                + ": " + error.getDefaultMessage())
                        .toList(),
                request
        );
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidRequest(
            HttpMessageNotReadableException ex,
            WebRequest request) {

        logger.warn("Invalid request body received: {}",
                request.getDescription(false));

        return buildResponse(
                HttpStatus.BAD_REQUEST,
                "Invalid Request",
                "Invalid event data or event type. Check the submitted JSON.",
                request
        );
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<Map<String, Object>> handleDatabaseConflict(
            DataIntegrityViolationException ex,
            WebRequest request) {

        logger.error("Database integrity violation for request: {}",
                request.getDescription(false), ex);

        return buildResponse(
                HttpStatus.CONFLICT,
                "Database Conflict",
                "The request conflicts with an existing database record "
                        + "or database constraint.",
                request
        );
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalState(
            IllegalStateException ex,
            WebRequest request) {

        logger.warn("Operation conflict: {}", ex.getMessage());

        return buildResponse(
                HttpStatus.CONFLICT,
                "Operation Conflict",
                ex.getMessage(),
                request
        );
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(
            IllegalArgumentException ex,
            WebRequest request) {

        logger.warn("Invalid argument: {}", ex.getMessage());

        return buildResponse(
                HttpStatus.BAD_REQUEST,
                "Invalid Argument",
                ex.getMessage(),
                request
        );
    }

    @ExceptionHandler(RuntimeException.class)
    public ResponseEntity<Map<String, Object>> handleRuntimeException(
            RuntimeException ex,
            WebRequest request) {

        String path = request.getDescription(false)
                .replace("uri=", "");

        logger.error(
                "Unhandled runtime exception while processing request: {}",
                path,
                ex
        );

        if (ex.getMessage() != null
                && ex.getMessage().startsWith("Incident not found")) {

            return buildResponse(
                    HttpStatus.NOT_FOUND,
                    "Not Found",
                    ex.getMessage(),
                    request
            );
        }

        return buildResponse(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "An unexpected server error occurred.",
                request
        );
    }

    private ResponseEntity<Map<String, Object>> buildResponse(
            HttpStatus status,
            String error,
            Object message,
            WebRequest request) {

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("timestamp", Instant.now());
        response.put("status", status.value());
        response.put("error", error);
        response.put("message", message);

        response.put(
                "path",
                request.getDescription(false).replace("uri=", "")
        );

        return ResponseEntity.status(status).body(response);
    }
}
