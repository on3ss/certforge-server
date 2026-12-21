package dev.certforge.server.signing;

public class SigningException extends RuntimeException {

    private final ErrorCode code;

    public SigningException(ErrorCode code) {
        super(code.name());
        this.code = code;
    }

    public ErrorCode code() {
        return code;
    }
}