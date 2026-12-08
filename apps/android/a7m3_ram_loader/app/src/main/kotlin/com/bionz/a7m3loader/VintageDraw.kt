package com.bionz.a7m3loader

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapShader
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin
import kotlin.random.Random

/**
 * Shared palette, typefaces and procedural textures for the vintage rangefinder UI.
 * Everything is generated on the device with Canvas and Shaders, from fixed seeds,
 * so the surfaces look the same on every launch and no bitmap assets are shipped.
 */
internal object Vintage {
    const val STEEL_LIGHT = 0xFFD8DCE0.toInt()
    const val STEEL_MID = 0xFF8E959E.toInt()
    const val STEEL_END = 0xFFB5BBC2.toInt()
    const val LEATHER = 0xFF141517.toInt()
    const val SIGNAL_RED = 0xFFC93B2B.toInt()
    const val ENGRAVE_DARK = 0xFF3B4047.toInt()
    const val LENS_INK = 0xFFE9E3D2.toInt()
    const val THREAD = 0xFF8C7B5A.toInt()
    const val PHOSPHOR = 0xFFF2D9A0.toInt()
    const val TAPE_AMBER = 0xFFFFB547.toInt()

    const val LED_OFF = 0xFF5A5F66.toInt()
    const val LED_AMBER = 0xFFFFB000.toInt()
    const val LED_ORANGE = 0xFFFF5A0A.toInt()
    const val LED_GREEN = 0xFF39FF6A.toInt()
    const val LED_RED = 0xFFFF3B30.toInt()

    val SERIF: Typeface = Typeface.create(Typeface.SERIF, Typeface.BOLD)
    val SERIF_PLAIN: Typeface = Typeface.create(Typeface.SERIF, Typeface.NORMAL)
    val MONO: Typeface = Typeface.create(Typeface.MONOSPACE, Typeface.NORMAL)
    val MONO_BOLD: Typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)

    fun dp(context: Context, v: Float): Float = v * context.resources.displayMetrics.density

    fun alpha(color: Int, a: Int): Int = Color.argb(a, Color.red(color), Color.green(color), Color.blue(color))

    /**
     * Horizontally brushed steel: a vertical tonal gradient (#D8DCE0 -> #8E959E -> #B5BBC2),
     * thousands of faint horizontal streaks, short micro-scratches and a few soft wear patches.
     */
    fun brushedSteel(w: Int, h: Int, seed: Long, density: Float): Bitmap {
        val bmp = Bitmap.createBitmap(max(1, w), max(1, h), Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        val wf = w.toFloat()
        val hf = h.toFloat()
        val base = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            shader = LinearGradient(
                0f, 0f, 0f, hf,
                intArrayOf(STEEL_LIGHT, STEEL_MID, STEEL_END),
                floatArrayOf(0f, 0.58f, 1f),
                Shader.TileMode.CLAMP,
            )
        }
        c.drawRect(0f, 0f, wf, hf, base)

        val rnd = Random(seed)
        val streak = Paint().apply { strokeWidth = max(1f, density * 0.45f) }
        var y = 0f
        while (y < hf) {
            val a = rnd.nextInt(5, 24)
            streak.color = if (rnd.nextBoolean()) Color.argb(a, 255, 255, 255) else Color.argb(a, 0, 0, 0)
            val x0 = rnd.nextFloat() * wf * 0.5f - wf * 0.2f
            val len = wf * (0.35f + rnd.nextFloat() * 1.1f)
            c.drawLine(x0, y, x0 + len, y, streak)
            y += density * (0.25f + rnd.nextFloat() * 0.55f)
        }

        val scratch = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeWidth = max(1f, density * 0.35f) }
        val scratches = (w * h / (2600f * density)).toInt().coerceIn(30, 600)
        repeat(scratches) {
            val sx = rnd.nextFloat() * wf
            val sy = rnd.nextFloat() * hf
            val ang = (rnd.nextFloat() - 0.5f) * 0.9f
            val len = density * (2f + rnd.nextFloat() * 11f)
            scratch.color = if (rnd.nextInt(3) == 0) Color.argb(rnd.nextInt(30, 70), 255, 255, 255)
            else Color.argb(rnd.nextInt(18, 45), 20, 22, 26)
            c.drawLine(sx, sy, sx + cos(ang) * len, sy + sin(ang) * len, scratch)
        }

        val wear = Paint(Paint.ANTI_ALIAS_FLAG)
        repeat(5) {
            val cx = rnd.nextFloat() * wf
            val cy = rnd.nextFloat() * hf
            val r = density * (24f + rnd.nextFloat() * 60f)
            val tint = if (rnd.nextBoolean()) Color.argb(18, 255, 255, 255) else Color.argb(16, 40, 34, 26)
            wear.shader = RadialGradient(cx, cy, r, tint, Color.TRANSPARENT, Shader.TileMode.CLAMP)
            c.drawCircle(cx, cy, r, wear)
        }

        val sheen = Paint().apply {
            shader = LinearGradient(
                0f, 0f, wf, 0f,
                intArrayOf(Color.argb(0, 255, 255, 255), Color.argb(34, 255, 255, 255), Color.argb(0, 255, 255, 255)),
                floatArrayOf(0.15f, 0.42f, 0.7f),
                Shader.TileMode.CLAMP,
            )
        }
        c.drawRect(0f, 0f, wf, hf, sheen)
        return bmp
    }

    /** A repeating tile of pebbled black leatherette (#141517) with lit/shaded grains. */
    fun leatherTile(size: Int, seed: Long, density: Float): Bitmap {
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(LEATHER)
        val rnd = Random(seed)
        val p = Paint(Paint.ANTI_ALIAS_FLAG)
        val cell = density * 3.2f
        val n = (size / cell).toInt()
        for (gy in 0..n) for (gx in 0..n) {
            val cx = gx * cell + (rnd.nextFloat() - 0.5f) * cell * 0.8f
            val cy = gy * cell + (rnd.nextFloat() - 0.5f) * cell * 0.8f
            val r = cell * (0.32f + rnd.nextFloat() * 0.3f)
            // pebble: shaded lower-right, lit upper-left
            p.color = Color.argb(rnd.nextInt(70, 120), 0, 0, 0)
            drawWrapped(c, cx + r * 0.35f, cy + r * 0.35f, r, size.toFloat(), p)
            p.color = Color.argb(rnd.nextInt(8, 20), 255, 255, 255)
            drawWrapped(c, cx - r * 0.25f, cy - r * 0.25f, r * 0.8f, size.toFloat(), p)
        }
        // fine speckle
        repeat(size * size / (int(density * 24f))) {
            p.color = if (rnd.nextBoolean()) Color.argb(14, 255, 255, 255) else Color.argb(50, 0, 0, 0)
            c.drawPoint(rnd.nextFloat() * size, rnd.nextFloat() * size, p)
        }
        return bmp
    }

    private fun int(v: Float): Int = max(1, v.toInt())

    /** Draws a circle and its copies across tile edges so the tile repeats without seams. */
    private fun drawWrapped(c: Canvas, x: Float, y: Float, r: Float, s: Float, p: Paint) {
        for (dx in -1..1) for (dy in -1..1) {
            val px = x + dx * s
            val py = y + dy * s
            if (px + r >= 0 && px - r <= s && py + r >= 0 && py - r <= s) c.drawCircle(px, py, r, p)
        }
    }

    fun leatherPaint(context: Context): Paint {
        val d = context.resources.displayMetrics.density
        val tile = leatherTile((96 * d).toInt().coerceAtLeast(64), 0x7A3C11L, d)
        return Paint(Paint.ANTI_ALIAS_FLAG).apply {
            shader = BitmapShader(tile, Shader.TileMode.REPEAT, Shader.TileMode.REPEAT)
        }
    }

    /** Light-from-top-left bevel stroke around a rounded rectangle. */
    fun bevel(c: Canvas, r: RectF, radius: Float, width: Float, light: Int, dark: Int, inset: Boolean = false) {
        val p = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = width
            shader = LinearGradient(
                r.left, r.top, r.right, r.bottom,
                if (inset) intArrayOf(dark, dark, light) else intArrayOf(light, light, dark),
                floatArrayOf(0f, 0.35f, 1f),
                Shader.TileMode.CLAMP,
            )
        }
        val half = width / 2f
        c.drawRoundRect(RectF(r.left + half, r.top + half, r.right - half, r.bottom - half), radius, radius, p)
    }

    /** Slotted countersunk screw head. */
    fun screw(c: Canvas, cx: Float, cy: Float, r: Float, angle: Float) {
        val p = Paint(Paint.ANTI_ALIAS_FLAG)
        p.color = Color.argb(90, 0, 0, 0)
        c.drawCircle(cx + r * 0.12f, cy + r * 0.18f, r * 1.05f, p)
        p.shader = RadialGradient(cx - r * 0.35f, cy - r * 0.35f, r * 1.6f, STEEL_LIGHT, 0xFF6E747C.toInt(), Shader.TileMode.CLAMP)
        c.drawCircle(cx, cy, r, p)
        p.shader = null
        p.style = Paint.Style.STROKE
        p.strokeWidth = r * 0.12f
        p.color = Color.argb(110, 30, 32, 36)
        c.drawCircle(cx, cy, r * 0.94f, p)
        p.strokeWidth = r * 0.24f
        p.strokeCap = Paint.Cap.ROUND
        p.color = 0xFF3A3F45.toInt()
        val dx = cos(angle) * r * 0.62f
        val dy = sin(angle) * r * 0.62f
        c.drawLine(cx - dx, cy - dy, cx + dx, cy + dy, p)
        p.color = Color.argb(90, 255, 255, 255)
        p.strokeWidth = r * 0.08f
        c.drawLine(cx - dx, cy - dy + r * 0.16f, cx + dx, cy + dy + r * 0.16f, p)
    }

    /** Text cut into metal: dark core, a shadow on the upper edge and a highlight below. */
    fun engravedText(c: Canvas, text: String, x: Float, y: Float, p: Paint, depth: Float, core: Int = ENGRAVE_DARK) {
        val keep = p.color
        p.color = Color.argb(150, 255, 255, 255)
        c.drawText(text, x, y + depth, p)
        p.color = Color.argb(120, 0, 0, 0)
        c.drawText(text, x, y - depth * 0.6f, p)
        p.color = core
        c.drawText(text, x, y, p)
        p.color = keep
    }
}
