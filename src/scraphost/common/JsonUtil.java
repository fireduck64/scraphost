package scraphost.common;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class JsonUtil {
  private static final ObjectMapper MAPPER =
      new ObjectMapper()
          .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
          .enable(SerializationFeature.INDENT_OUTPUT);

  private static final ObjectMapper COMPACT_MAPPER =
      new ObjectMapper()
          .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

  private JsonUtil() {}

  public static ObjectMapper mapper() {
    return MAPPER;
  }

  public static String toJson(Object value) {
    try {
      return COMPACT_MAPPER.writeValueAsString(value);
    } catch (IOException e) {
      throw new IllegalStateException("JSON serialization failed", e);
    }
  }

  public static String toPrettyJson(Object value) {
    try {
      return MAPPER.writeValueAsString(value);
    } catch (IOException e) {
      throw new IllegalStateException("JSON serialization failed", e);
    }
  }

  public static <T> T fromJson(String json, Class<T> type) throws IOException {
    return COMPACT_MAPPER.readValue(json, type);
  }

  public static <T> T fromBytes(byte[] bytes, Class<T> type) throws IOException {
    return COMPACT_MAPPER.readValue(bytes, type);
  }

  public static <T> T readFile(Path path, Class<T> type) throws IOException {
    return COMPACT_MAPPER.readValue(Files.readAllBytes(path), type);
  }

  public static void writeFileAtomically(Path path, Object value) throws IOException {
    AtomicFiles.writeString(path, toPrettyJson(value) + "\n");
  }
}
