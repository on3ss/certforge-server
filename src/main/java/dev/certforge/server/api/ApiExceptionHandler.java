package dev.certforge.server.api;

import org.springframework.http.*;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;

@RestControllerAdvice
class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ApiExceptionHandler.class);

    record ApiError(ErrorCode error, String message) {
    }

    /**
     * Gives Spring's own request errors the same shape.
     */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex, Object body,
                                                             HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        return ResponseEntity.status(status).headers(headers)
                .body(new ApiError(ErrorCode.BAD_REQUEST, "Invalid request"));
    }

    static HttpStatus statusFor(ErrorCode code) {
        return switch (code) {
            case BAD_REQUEST, HTTPS_REQUIRED -> HttpStatus.BAD_REQUEST;
            case UNAUTHORIZED -> HttpStatus.UNAUTHORIZED;
            case ORIGIN_NOT_ALLOWED -> HttpStatus.FORBIDDEN;
            case SESSION_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case INVALID_STATE -> HttpStatus.CONFLICT;
            case SESSION_EXPIRED -> HttpStatus.GONE;
            case CERTIFICATE_REJECTED, UNSUPPORTED_KEY, SIGNATURE_INVALID -> HttpStatus.UNPROCESSABLE_CONTENT;
            case RATE_LIMITED -> HttpStatus.TOO_MANY_REQUESTS;
            case INTERNAL_ERROR -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }

    @ExceptionHandler(SigningException.class)
    ResponseEntity<ApiError> signing(SigningException e) {
        HttpStatus status = statusFor(e.code());
        return ResponseEntity.status(status).body(new ApiError(e.code(), status.getReasonPhrase()));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiError> unexpected(Exception e) {
        StackTraceElement[] trace = e.getStackTrace();
        log.error("Unexpected {} at {}", e.getClass().getName(), trace.length > 0 ? trace[0] : "unknown");
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ApiError(ErrorCode.INTERNAL_ERROR, "Internal Server Error"));
    }
}