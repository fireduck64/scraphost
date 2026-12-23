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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.imageio.ImageIO;
import scraphost.common.AtomicFiles;

/**
 * Renders the ScrapHost application icon at multiple DPI sizes for Swing windows,
 * the OS System Tray, and Windows .ico packaging.
 */
public final class AppIcon {
  private static final int[] SIZES = {16, 32, 48, 64, 256};

  private AppIcon() {}

  public static List<Image> windowIcons() {
    List<Image> list = new ArrayList<>(SIZES.length);
    for (int s : SIZES) {
      list.add(render(s));
    }
    return list;
  }

  public static BufferedImage render(int size) {
    BufferedImage img = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
    Graphics2D g = img.createGraphics();
    try {
      g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
      g.setRenderingHint(
          RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

      float pad = Math.max(1f, size * 0.06f);
      float box = size - pad * 2f;
      float arc = size * 0.24f;

      // Rich forest-emerald to teal badge background
      g.setPaint(
          new GradientPaint(
              0, pad, new Color(22, 121, 75),
              size, size - pad, new Color(13, 71, 86)));
      g.fill(new RoundRectangle2D.Float(pad, pad, box, box, arc, arc));

      // Crisp inner border
      g.setColor(new Color(255, 255, 255, 55));
      g.setStroke(new BasicStroke(Math.max(1f, size * 0.035f)));
      g.draw(new RoundRectangle2D.Float(pad, pad, box, box, arc, arc));

      // Stylized "S" + status LED dot representing a home server box
      g.setColor(Color.WHITE);
      int fontSize = Math.max(10, Math.round(size * 0.58f));
      g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, fontSize));
      FontMetrics fm = g.getFontMetrics();
      String glyph = "S";
      int tx = (size - fm.stringWidth(glyph)) / 2 - Math.max(0, Math.round(size * 0.03f));
      int ty = (size - fm.getHeight()) / 2 + fm.getAscent();
      g.drawString(glyph, tx, ty);

      // Bright green "online" beacon dot in top-right corner
      int dot = Math.max(3, Math.round(size * 0.16f));
      int dx = Math.round(size - pad - dot * 1.45f);
      int dy = Math.round(pad + dot * 0.45f);
      g.setColor(new Color(134, 239, 172));
      g.fillOval(dx, dy, dot, dot);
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
    // ICONDIR header (little-endian): reserved=0, type=1 (ICO), count=N
    writeShortLE(out, 0);
    writeShortLE(out, 1);
    writeShortLE(out, icoSizes.length);

    int offset = 6 + (16 * icoSizes.length);
    for (int i = 0; i < icoSizes.length; i++) {
      int sz = icoSizes[i];
      byte[] frame = pngFrames.get(i);
      out.writeByte(sz == 256 ? 0 : sz); // width (0 means 256)
      out.writeByte(sz == 256 ? 0 : sz); // height (0 means 256)
      out.writeByte(0); // palette colors
      out.writeByte(0); // reserved
      writeShortLE(out, 1); // color planes
      writeShortLE(out, 32); // bits per pixel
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
