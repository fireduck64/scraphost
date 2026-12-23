package scraphost.server;

public final class ApiException extends RuntimeException {
  private final int httpStatus;
  private final String errorCode;
  private final Integer retryAfterSeconds;

  public ApiException(int httpStatus, String errorCode, String message) {
    this(httpStatus, errorCode, message, null);
  }

  public ApiException(
      int httpStatus, String errorCode, String message, Integer retryAfterSeconds) {
    super(message);
    this.httpStatus = httpStatus;
    this.errorCode = errorCode;
    this.retryAfterSeconds = retryAfterSeconds;
  }

  public int httpStatus() {
    return httpStatus;
  }

  public String errorCode() {
    return errorCode;
  }

  public Integer retryAfterSeconds() {
    return retryAfterSeconds;
  }
}
