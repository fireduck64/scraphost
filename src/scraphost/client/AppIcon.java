package scraphost.client;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.imageio.ImageIO;
import scraphost.common.AtomicFiles;

/**
 * Loads the bundled ScrapHost brutalist silver-and-rust duck icon and scales it cleanly
 * at multiple DPI sizes for Swing windows, the OS System Tray, and Windows .ico packaging.
 */
public final class AppIcon {
  private static final int[] SIZES = {16, 32, 48, 64, 256};
  private static final BufferedImage MASTER_ICON = loadBundledMasterIcon();

  private AppIcon() {}

  private static BufferedImage loadBundledMasterIcon() {
    try (InputStream in = AppIcon.class.getResourceAsStream("/scraphost-icon-256.png")) {
      if (in != null) {
        return ImageIO.read(in);
      }
    } catch (IOException ignored) {
    }
    return null;
  }

  public static List<Image> windowIcons() {
    List<Image> list = new ArrayList<>(SIZES.length);
    for (int s : SIZES) {
      list.add(render(s));
    }
    return list;
  }

  public static BufferedImage render(int size) {
    if (MASTER_ICON != null) {
      if (MASTER_ICON.getWidth() == size && MASTER_ICON.getHeight() == size) {
        return MASTER_ICON;
      }
      BufferedImage scaled = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
      Graphics2D g = scaled.createGraphics();
      try {
        g.setRenderingHint(
            RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
        g.setRenderingHint(
            RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        g.setRenderingHint(
            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.drawImage(MASTER_ICON, 0, 0, size, size, null);
      } finally {
        g.dispose();
      }
      return scaled;
    }
    return renderFallbackBadge(size);
  }

  private static BufferedImage renderFallbackBadge(int size) {
    BufferedImage img = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
    Graphics2D g = img.createGraphics();
    try {
      g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
      g.setRenderingHint(
          RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
      float pad = Math.max(1f, size * 0.06f);
      float box = size - pad * 2f;
      float arc = size * 0.24f;
      g.setPaint(
          new GradientPaint(
              0, pad, new Color(22, 121, 75),
              size, size - pad, new Color(13, 71, 86)));
      g.fill(new RoundRectangle2D.Float(pad, pad, box, box, arc, arc));
      g.setColor(new Color(255, 255, 255, 55));
      g.setStroke(new BasicStroke(Math.max(1f, size * 0.035f)));
      g.draw(new RoundRectangle2D.Float(pad, pad, box, box, arc, arc));
      g.setColor(Color.WHITE);
      int fontSize = Math.max(10, Math.round(size * 0.58f));
      g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, fontSize));
      FontMetrics fm = g.getFontMetrics();
      String glyph = "S";
      int tx = (size - fm.stringWidth(glyph)) / 2;
      int ty = (size - fm.getHeight()) / 2 + fm.getAscent();
      g.drawString(glyph, tx, ty);
    } finally {
      g.dispose();
    }
    return img;
  }

  /**
   * Writes a standard multi-resolution Windows .ico file (PNG-encoded frames at
   * 16x16, 32x32, 48x48, and 256x256) accepted by Windows 10/11 and WiX jpackage.
   */
  public static void writeWindowsIco(Path targetIcoPath) throws IOException {
    int[] icoSizes = {16, 32, 48, 256};
    List<byte[]> pngFrames = new ArrayList<>(icoSizes.length);
    for (int sz : icoSizes) {
      ByteArrayOutputStream pngOut = new ByteArrayOutputStream();
      ImageIO.write(render(sz), "PNG", pngOut);
      pngFrames.add(pngOut.toByteArray());
    }

    ByteArrayOutputStream ico = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(ico);
    writeShortLE(out, 0);
    writeShortLE(out, 1);
    writeShortLE(out, icoSizes.length);

    int offset = 6 + (16 * icoSizes.length);
    for (int i = 0; i < icoSizes.length; i++) {
      int sz = icoSizes[i];
      byte[] frame = pngFrames.get(i);
      out.writeByte(sz == 256 ? 0 : sz);
      out.writeByte(sz == 256 ? 0 : sz);
      out.writeByte(0);
      out.writeByte(0);
      writeShortLE(out, 1);
      writeShortLE(out, 32);
      writeIntLE(out, frame.length);
      writeIntLE(out, offset);
      offset += frame.length;
    }

    for (byte[] frame : pngFrames) {
      out.write(frame);
    }
    out.flush();
    AtomicFiles.writeBytes(targetIcoPath, ico.toByteArray());
  }

  private static void writeShortLE(DataOutputStream out, int v) throws IOException {
    out.writeByte(v & 0xFF);
    out.writeByte((v >>> 8) & 0xFF);
  }

  private static void writeIntLE(DataOutputStream out, int v) throws IOException {
    out.writeByte(v & 0xFF);
    out.writeByte((v >>> 8) & 0xFF);
    out.writeByte((v >>> 16) & 0xFF);
    out.writeByte((v >>> 24) & 0xFF);
  }

  public static void main(String[] args) throws Exception {
    if (args.length < 1) {
      throw new IllegalArgumentException("Usage: AppIcon <output.ico>");
    }
    writeWindowsIco(Path.of(args[0]));
  }
}
