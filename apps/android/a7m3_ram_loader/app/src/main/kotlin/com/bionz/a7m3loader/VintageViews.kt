package com.bionz.a7m3loader

import android.animation.ArgbEvaluator
import android.annotation.SuppressLint
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.Shader
import android.util.AttributeSet
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/** Brushed-steel top/bottom plate with bevelled edges and four corner screws. */
class BrushedPlateView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : FrameLayout(context, attrs) {
    private var texture: Bitmap? = null
    private val d = resources.displayMetrics.density
    private val seed = (id.toLong() xor 0x51DE).coerceAtLeast(1)

    init { setWillNotDraw(false) }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        texture?.recycle()
        texture = if (w > 0 && h > 0) Vintage.brushedSteel(w, h, seed, d).also { drawEdges(Canvas(it), w.toFloat(), h.toFloat()) } else null
    }

    override fun onDraw(canvas: Canvas) {
        texture?.let { canvas.drawBitmap(it, 0f, 0f, null) }
    }

    /** Bevels and corner screws, baked into the texture once per size. */
    private fun drawEdges(canvas: Canvas, w: Float, h: Float) {
        val p = Paint(Paint.ANTI_ALIAS_FLAG)
        // top highlight and bottom shadow edges
        p.shader = LinearGradient(0f, 0f, 0f, 3 * d, Color.argb(200, 255, 255, 255), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        canvas.drawRect(0f, 0f, w, 3 * d, p)
        p.shader = LinearGradient(0f, h - 4 * d, 0f, h, Color.TRANSPARENT, Color.argb(150, 20, 22, 26), Shader.TileMode.CLAMP)
        canvas.drawRect(0f, h - 4 * d, w, h, p)
        p.shader = null
        p.color = Color.argb(140, 255, 255, 255)
        canvas.drawRect(0f, 0f, w, d * 0.8f, p)
        p.color = Color.argb(170, 10, 11, 13)
        canvas.drawRect(0f, h - d, w, h, p)
        val sr = 3.6f * d
        val m = 9 * d
        Vintage.screw(canvas, m, m, sr, 0.6f)
        Vintage.screw(canvas, w - m, m, sr, 2.1f)
        Vintage.screw(canvas, m, h - m, sr, 1.2f)
        Vintage.screw(canvas, w - m, h - m, sr, -0.4f)
    }
}

/** Black pebbled leatherette body with stitched, bevelled top and bottom edges. */
class LeatherBodyView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : FrameLayout(context, attrs) {
    private val d = resources.displayMetrics.density
    private val leather = Vintage.leatherPaint(context)
    private val shade = Paint(Paint.ANTI_ALIAS_FLAG)
    private val stitch = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.6f * d
        strokeCap = Paint.Cap.ROUND
        pathEffect = DashPathEffect(floatArrayOf(5f * d, 3.4f * d), 0f)
    }

    private var cache: Bitmap? = null

    init { setWillNotDraw(false) }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        cache?.recycle()
        cache = if (w > 0 && h > 0) {
            Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { paintLeather(Canvas(it), w.toFloat(), h.toFloat()) }
        } else null
    }

    override fun onDraw(canvas: Canvas) {
        cache?.let { canvas.drawBitmap(it, 0f, 0f, null) }
    }

    private fun paintLeather(canvas: Canvas, w: Float, h: Float) {
        canvas.drawRect(0f, 0f, w, h, leather)
        // vignette towards the sides gives the body some curvature
        shade.shader = LinearGradient(0f, 0f, w, 0f,
            intArrayOf(Color.argb(110, 0, 0, 0), Color.TRANSPARENT, Color.TRANSPARENT, Color.argb(110, 0, 0, 0)),
            floatArrayOf(0f, 0.18f, 0.82f, 1f), Shader.TileMode.CLAMP)
        canvas.drawRect(0f, 0f, w, h, shade)
        // recess shadow under the top plate and lip above the bottom plate
        shade.shader = LinearGradient(0f, 0f, 0f, 14 * d, Color.argb(200, 0, 0, 0), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        canvas.drawRect(0f, 0f, w, 14 * d, shade)
        shade.shader = LinearGradient(0f, h - 10 * d, 0f, h, Color.TRANSPARENT, Color.argb(170, 0, 0, 0), Shader.TileMode.CLAMP)
        canvas.drawRect(0f, h - 10 * d, w, h, shade)
        shade.shader = null
        shade.color = Color.argb(36, 255, 255, 255)
        canvas.drawRect(0f, h - 11 * d, w, h - 10.2f * d, shade)
        // stitching: dark groove + thread
        for (y in floatArrayOf(18 * d, h - 20 * d)) {
            stitch.color = Color.argb(160, 0, 0, 0)
            canvas.drawLine(10 * d, y + 1.2f * d, w - 10 * d, y + 1.2f * d, stitch)
            stitch.color = Vintage.THREAD
            canvas.drawLine(10 * d, y, w - 10 * d, y, stitch)
        }
    }
}

/** Small raised nameplate with engraved serif lettering: "A7 III • MLV2" / "RAM LOADER". */
class EngravedPlateView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {
    private val d = resources.displayMetrics.density
    private val line1 = context.getString(R.string.nameplate_line1)
    private val line2 = context.getString(R.string.nameplate_line2)
    private val big = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Vintage.SERIF; textSize = 17 * d; letterSpacing = 0.04f }
    private val small = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Vintage.SERIF_PLAIN; textSize = 10.5f * d; letterSpacing = 0.32f }
    private var texture: Bitmap? = null

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val w = (max(big.measureText(line1), small.measureText(line2)) + 30 * d).toInt()
        val h = (58 * d).toInt()
        setMeasuredDimension(resolveSize(w, widthMeasureSpec), resolveSize(h, heightMeasureSpec))
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        texture?.recycle()
        texture = null
        if (w <= 0 || h <= 0) return
        val steel = Vintage.brushedSteel(w, h, 0xE6A7L, d)
        texture = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { paintPlate(Canvas(it), steel, w.toFloat(), h.toFloat()) }
        steel.recycle()
    }

    override fun onDraw(canvas: Canvas) {
        texture?.let { canvas.drawBitmap(it, 0f, 0f, null) }
    }

    private fun paintPlate(canvas: Canvas, steel: Bitmap, w: Float, h: Float) {
        val r = RectF(0f, 0f, w, h)
        val rad = 5 * d
        val p = Paint(Paint.ANTI_ALIAS_FLAG)
        // drop shadow onto the plate below
        p.color = Color.argb(80, 0, 0, 0)
        canvas.drawRoundRect(RectF(r.left + d, r.top + 2 * d, r.right, r.bottom), rad, rad, p)
        val body = RectF(r.left, r.top, r.right - d, r.bottom - 2 * d)
        canvas.save()
        val clip = Path().apply { addRoundRect(body, rad, rad, Path.Direction.CW) }
        canvas.clipPath(clip)
        canvas.drawBitmap(steel, 0f, 0f, null)
        p.shader = LinearGradient(0f, body.top, 0f, body.bottom, Color.argb(60, 255, 255, 255), Color.argb(40, 0, 0, 0), Shader.TileMode.CLAMP)
        canvas.drawRect(body, p)
        p.shader = null
        canvas.restore()
        Vintage.bevel(canvas, body, rad, 1.6f * d, Color.argb(230, 255, 255, 255), Color.argb(200, 40, 44, 50))
        // rivets
        val rv = 2.2f * d
        Vintage.screw(canvas, body.left + 7 * d, body.centerY(), rv, 0.3f)
        Vintage.screw(canvas, body.right - 7 * d, body.centerY(), rv, 1.9f)
        val cx = body.centerX()
        big.textAlign = Paint.Align.CENTER
        small.textAlign = Paint.Align.CENTER
        Vintage.engravedText(canvas, line1, cx, body.top + body.height() * 0.50f, big, 0.9f * d)
        Vintage.engravedText(canvas, line2, cx, body.top + body.height() * 0.82f, small, 0.7f * d, 0xFF4A5058.toInt())
    }
}

/** Pilot lamp: metal bezel, coloured dome and a RadialGradient halo; can pulse while busy. */
class PilotLedView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {
    private val d = resources.displayMetrics.density
    private var color = Vintage.LED_OFF
    private var lit = false
    private var glow = 1f
    private var colorAnim: ValueAnimator? = null
    private val pulse = ValueAnimator.ofFloat(0.45f, 1f).apply {
        duration = 700
        repeatMode = ValueAnimator.REVERSE
        repeatCount = ValueAnimator.INFINITE
        addUpdateListener { glow = it.animatedValue as Float; invalidate() }
    }
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)

    /** [lit] = false draws the dark, unpowered lamp (no halo). */
    fun setState(newColor: Int, lit: Boolean, pulsing: Boolean) {
        this.lit = lit
        if (newColor != color) {
            colorAnim?.cancel()
            colorAnim = ValueAnimator.ofObject(ArgbEvaluator(), color, newColor).apply {
                duration = 260
                addUpdateListener { color = it.animatedValue as Int; invalidate() }
                start()
            }
        }
        if (pulsing && !pulse.isStarted) pulse.start()
        if (!pulsing && pulse.isStarted) { pulse.cancel(); glow = 1f }
        invalidate()
    }

    override fun onDetachedFromWindow() {
        pulse.cancel()
        colorAnim?.cancel()
        super.onDetachedFromWindow()
    }

    private var bezelCache: Bitmap? = null
    private var shaderColor = 0
    private var shaderLit = false
    private var haloShader: Shader? = null
    private var domeShader: Shader? = null
    private var shineShader: Shader? = null
    private val shineOval = RectF()

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        bezelCache?.recycle()
        bezelCache = null
        haloShader = null
        if (w > 0 && h > 0) {
            bezelCache = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { paintBezel(Canvas(it)) }
        }
    }

    /** Shadow, machined bezel and the dark socket: they never change, so they are drawn once. */
    private fun paintBezel(c: Canvas) {
        val cx = width / 2f
        val cy = height / 2f
        val r = min(width, height) / 2f
        val bezel = r * 0.56f
        val dome = r * 0.40f
        val bp = Paint(Paint.ANTI_ALIAS_FLAG)
        bp.color = Color.argb(110, 0, 0, 0)
        c.drawCircle(cx + d * 0.6f, cy + d, bezel, bp)
        bp.shader = LinearGradient(cx - bezel, cy - bezel, cx + bezel, cy + bezel, intArrayOf(0xFFF4F6F8.toInt(), 0xFF9AA1A9.toInt(), 0xFF4D535A.toInt()), null, Shader.TileMode.CLAMP)
        c.drawCircle(cx, cy, bezel, bp)
        bp.shader = LinearGradient(cx - bezel, cy - bezel, cx + bezel, cy + bezel, intArrayOf(0xFF3E444B.toInt(), 0xFFC9CED4.toInt()), null, Shader.TileMode.CLAMP)
        c.drawCircle(cx, cy, bezel * 0.84f, bp)
        bp.shader = null
        bp.color = 0xFF0B0C0E.toInt()
        c.drawCircle(cx, cy, dome * 1.06f, bp)
    }

    /** Colour-dependent shaders; rebuilt only when the lamp colour changes (not while pulsing). */
    private fun ensureShaders(cx: Float, cy: Float, r: Float, dome: Float) {
        if (haloShader != null && shaderColor == color && shaderLit == lit) return
        shaderColor = color
        shaderLit = lit
        haloShader = RadialGradient(cx, cy, r, intArrayOf(Vintage.alpha(color, 170), Vintage.alpha(color, 60), Color.TRANSPARENT),
            floatArrayOf(0.25f, 0.6f, 1f), Shader.TileMode.CLAMP)
        val core = if (lit) color else darken(color, 0.55f)
        val hot = if (lit) blend(color, Color.WHITE, 0.65f) else darken(color, 0.3f)
        domeShader = RadialGradient(cx - dome * 0.25f, cy - dome * 0.3f, dome * 1.35f,
            intArrayOf(hot, core, darken(core, 0.45f)), floatArrayOf(0f, 0.5f, 1f), Shader.TileMode.CLAMP)
        shineShader = RadialGradient(cx - dome * 0.35f, cy - dome * 0.45f, dome * 0.55f,
            Color.argb(if (lit) 230 else 120, 255, 255, 255), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        shineOval.set(cx - dome * 0.75f, cy - dome * 0.85f, cx + dome * 0.15f, cy - dome * 0.15f)
    }

    override fun onDraw(canvas: Canvas) {
        val cache = bezelCache ?: return
        val cx = width / 2f
        val cy = height / 2f
        val r = min(width, height) / 2f
        val dome = r * 0.40f
        ensureShaders(cx, cy, r, dome)
        p.style = Paint.Style.FILL
        p.color = Color.BLACK
        if (lit) {
            p.alpha = (255 * glow).toInt().coerceIn(0, 255)
            p.shader = haloShader
            canvas.drawCircle(cx, cy, r, p)
            p.alpha = 255
        }
        p.shader = null
        canvas.drawBitmap(cache, 0f, 0f, null)
        p.shader = domeShader
        canvas.drawCircle(cx, cy, dome, p)
        p.shader = shineShader
        canvas.drawOval(shineOval, p)
        p.shader = null
    }

    private fun darken(c: Int, f: Float) = Color.rgb((Color.red(c) * f).toInt(), (Color.green(c) * f).toInt(), (Color.blue(c) * f).toInt())
    private fun blend(a: Int, b: Int, t: Float) = Color.rgb(
        (Color.red(a) + (Color.red(b) - Color.red(a)) * t).toInt(),
        (Color.green(a) + (Color.green(b) - Color.green(a)) * t).toInt(),
        (Color.blue(a) + (Color.blue(b) - Color.blue(a)) * t).toInt(),
    )
}

/** Rangefinder-style viewfinder window: chrome bezel, dark glass, bright-line frame, diagonal reflection. */
class ViewfinderView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {
    private val d = resources.displayMetrics.density
    private var lines: List<Pair<String, Int>> = emptyList()
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Vintage.MONO_BOLD; textSize = 10.5f * d }
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)

    fun setLines(newLines: List<Pair<String, Int>>) {
        if (newLines == lines) return
        lines = newLines
        contentDescription = newLines.joinToString(". ") { it.first }
        requestLayout()
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val lh = text.fontSpacing
        val h = (max(3, lines.size) * lh + 26 * d).toInt()
        val w = (170 * d).toInt()
        setMeasuredDimension(resolveSize(w, widthMeasureSpec), resolveSize(h, heightMeasureSpec))
    }

    private val glass = RectF()
    private var frameCache: Bitmap? = null
    private var glareCache: Bitmap? = null

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        frameCache?.recycle()
        glareCache?.recycle()
        frameCache = null
        glareCache = null
        if (w <= 0 || h <= 0) return
        val outer = RectF(0f, 0f, w.toFloat(), h.toFloat() - d)
        glass.set(outer.left + 5 * d, outer.top + 5 * d, outer.right - 5 * d, outer.bottom - 5 * d)
        frameCache = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { paintFrame(Canvas(it), outer) }
        glareCache = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { paintGlare(Canvas(it)) }
    }

    /** Chrome bezel, dark glass and the bright-line frame corners. */
    private fun paintFrame(c: Canvas, outer: RectF) {
        val rad = 9 * d
        p.color = Color.argb(90, 0, 0, 0)
        c.drawRoundRect(RectF(outer.left + d, outer.top + 2 * d, outer.right, outer.bottom + d), rad, rad, p)
        p.shader = LinearGradient(0f, outer.top, 0f, outer.bottom, intArrayOf(0xFF5B6168.toInt(), 0xFF1E2125.toInt(), 0xFF6D737A.toInt()), null, Shader.TileMode.CLAMP)
        c.drawRoundRect(outer, rad, rad, p)
        Vintage.bevel(c, outer, rad, 1.4f * d, Color.argb(200, 255, 255, 255), Color.argb(220, 0, 0, 0), inset = true)
        p.shader = LinearGradient(0f, glass.top, 0f, glass.bottom, intArrayOf(0xFF1D2730.toInt(), 0xFF0B0F13.toInt(), 0xFF141B21.toInt()), null, Shader.TileMode.CLAMP)
        c.drawRoundRect(glass, rad * 0.6f, rad * 0.6f, p)
        p.shader = null
        p.style = Paint.Style.STROKE
        p.strokeWidth = 1.2f * d
        p.color = Vintage.alpha(Vintage.PHOSPHOR, 150)
        val fr = RectF(glass.left + 4 * d, glass.top + 4 * d, glass.right - 4 * d, glass.bottom - 4 * d)
        val k = 7 * d
        val corners = Path().apply {
            moveTo(fr.left, fr.top + k); lineTo(fr.left, fr.top); lineTo(fr.left + k, fr.top)
            moveTo(fr.right - k, fr.top); lineTo(fr.right, fr.top); lineTo(fr.right, fr.top + k)
            moveTo(fr.right, fr.bottom - k); lineTo(fr.right, fr.bottom); lineTo(fr.right - k, fr.bottom)
            moveTo(fr.left + k, fr.bottom); lineTo(fr.left, fr.bottom); lineTo(fr.left, fr.bottom - k)
        }
        c.drawPath(corners, p)
        p.style = Paint.Style.FILL
    }

    /** Diagonal reflection and top sheen, drawn over the text. */
    private fun paintGlare(c: Canvas) {
        c.clipRect(glass)
        val band = Path().apply {
            moveTo(glass.left + glass.width() * 0.52f, glass.top)
            lineTo(glass.left + glass.width() * 0.74f, glass.top)
            lineTo(glass.left + glass.width() * 0.46f, glass.bottom)
            lineTo(glass.left + glass.width() * 0.24f, glass.bottom)
            close()
        }
        p.shader = LinearGradient(glass.left, glass.top, glass.right, glass.bottom,
            intArrayOf(Color.argb(46, 255, 255, 255), Color.argb(10, 255, 255, 255)), null, Shader.TileMode.CLAMP)
        c.drawPath(band, p)
        p.shader = LinearGradient(0f, glass.top, 0f, glass.top + glass.height() * 0.45f, Color.argb(34, 255, 255, 255), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        c.drawRect(glass.left, glass.top, glass.right, glass.top + glass.height() * 0.45f, p)
        p.shader = null
    }

    override fun onDraw(canvas: Canvas) {
        val frame = frameCache ?: return
        canvas.drawBitmap(frame, 0f, 0f, null)
        val lh = text.fontSpacing
        var y = glass.top + 7 * d - text.ascent()
        canvas.save()
        canvas.clipRect(glass)
        for ((t, c) in lines) {
            text.color = c
            canvas.drawText(ellipsize(t, glass.width() - 16 * d), glass.left + 8 * d, y, text)
            y += lh
        }
        canvas.restore()
        glareCache?.let { canvas.drawBitmap(it, 0f, 0f, null) }
    }

    private fun ellipsize(s: String, maxW: Float): String {
        if (text.measureText(s) <= maxW) return s
        var end = s.length
        while (end > 1 && text.measureText(s, 0, end) + text.measureText("…") > maxW) end--
        return s.substring(0, end) + "…"
    }
}

/** Shared press-to-sink behaviour for the mechanical controls. */
abstract class MechanicalControl(context: Context, attrs: AttributeSet?) : View(context, attrs) {
    protected val d = resources.displayMetrics.density
    protected var press = 0f
    private var anim: ValueAnimator? = null

    init {
        isClickable = true
        isFocusable = true
    }

    protected open fun hit(x: Float, y: Float): Boolean = true

    override fun getAccessibilityClassName(): CharSequence = android.widget.Button::class.java.name

    override fun onFocusChanged(gainFocus: Boolean, direction: Int, previouslyFocusedRect: Rect?) {
        super.onFocusChanged(gainFocus, direction, previouslyFocusedRect)
        invalidate()
    }

    /** Amber outline for keyboard / D-pad focus, drawn by subclasses last. */
    private val focusPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; color = Vintage.TAPE_AMBER }
    private val focusRect = RectF()

    protected fun drawFocus(canvas: Canvas) {
        if (!isFocused) return
        focusPaint.strokeWidth = 2 * d
        focusRect.set(d, d, width - d, height - d)
        canvas.drawRoundRect(focusRect, 8 * d, 8 * d, focusPaint)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!isEnabled) return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!hit(event.x, event.y)) return false
                isPressed = true
                animatePress(1f, 70, DecelerateInterpolator())
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                val inside = event.x in 0f..width.toFloat() && event.y in 0f..height.toFloat()
                if (!inside && isPressed) { isPressed = false; animatePress(0f, 160, DecelerateInterpolator()) }
                return true
            }
            MotionEvent.ACTION_UP -> {
                val wasPressed = isPressed
                isPressed = false
                animatePress(0f, 260, OvershootInterpolator(2.6f))
                if (wasPressed) performClick()
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                isPressed = false
                animatePress(0f, 160, DecelerateInterpolator())
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        invalidate()
    }

    private fun animatePress(to: Float, ms: Long, interp: android.animation.TimeInterpolator) {
        anim?.cancel()
        anim = ValueAnimator.ofFloat(press, to).apply {
            duration = ms
            interpolator = interp
            addUpdateListener { press = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onDetachedFromWindow() {
        anim?.cancel()
        super.onDetachedFromWindow()
    }
}

/** Round machined secondary button (cable-release style) with a retry glyph and an engraved caption. */
class ShutterButtonView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : MechanicalControl(context, attrs) {
    var caption = ""
        set(v) { field = v; invalidate() }
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val label = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Vintage.SERIF; textSize = 9 * d; letterSpacing = 0.2f; textAlign = Paint.Align.CENTER }

    private fun geom(): Triple<Float, Float, Float> {
        val r = min(width.toFloat(), height - 14 * d) / 2f - 2 * d
        return Triple(width / 2f, r + 2 * d, r)
    }

    override fun hit(x: Float, y: Float): Boolean {
        val (cx, cy, r) = geom()
        val dx = x - cx
        val dy = y - cy
        return dx * dx + dy * dy <= r * r * 1.3f
    }

    // Redrawn only while a press animates or the enabled state changes, so the gradients are built inline.
    @SuppressLint("DrawAllocation")
    override fun onDraw(canvas: Canvas) {
        val (cx, cy, r) = geom()
        p.style = Paint.Style.FILL
        p.shader = RadialGradient(cx + r * 0.1f, cy + r * 0.2f, r * 1.25f, Color.argb(170, 0, 0, 0), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        canvas.drawCircle(cx, cy, r * 1.22f, p)
        // collar
        p.shader = LinearGradient(cx - r, cy - r, cx + r, cy + r, intArrayOf(0xFFEDEFF2.toInt(), 0xFF8E959E.toInt(), 0xFF3F454C.toInt()), null, Shader.TileMode.CLAMP)
        canvas.drawCircle(cx, cy, r, p)
        p.shader = LinearGradient(cx - r, cy - r, cx + r, cy + r, intArrayOf(0xFF3F454C.toInt(), 0xFFB5BBC2.toInt()), null, Shader.TileMode.CLAMP)
        canvas.drawCircle(cx, cy, r * 0.86f, p)
        // plunger (sinks when pressed)
        val pr = r * (0.74f - 0.04f * press)
        val off = press * 1.6f * d
        p.shader = RadialGradient(cx - pr * 0.3f, cy - pr * 0.35f + off, pr * 1.5f,
            intArrayOf(if (press > 0.5f) 0xFFC6CBD1.toInt() else 0xFFF6F7F9.toInt(), 0xFFA8AFB7.toInt(), 0xFF5E646B.toInt()),
            floatArrayOf(0f, 0.55f, 1f), Shader.TileMode.CLAMP)
        canvas.drawCircle(cx, cy + off, pr, p)
        p.shader = null
        // concentric machining rings
        p.style = Paint.Style.STROKE
        p.strokeWidth = 0.7f * d
        for (i in 1..4) {
            p.color = if (i % 2 == 0) Color.argb(40, 255, 255, 255) else Color.argb(36, 0, 0, 0)
            canvas.drawCircle(cx, cy + off, pr * (0.25f + i * 0.17f), p)
        }
        // retry glyph
        p.color = if (isEnabled) Vintage.SIGNAL_RED else 0xFF6E747C.toInt()
        p.strokeWidth = 2.2f * d
        p.strokeCap = Paint.Cap.ROUND
        val gr = pr * 0.42f
        val arc = RectF(cx - gr, cy + off - gr, cx + gr, cy + off + gr)
        canvas.drawArc(arc, -60f, 290f, false, p)
        p.style = Paint.Style.FILL
        val ang = (-60.0 * PI / 180.0)
        val tx = cx + gr * cos(ang).toFloat()
        val ty = cy + off + gr * sin(ang).toFloat()
        val head = Path().apply {
            moveTo(tx + 4.2f * d, ty - 1.2f * d)
            lineTo(tx - 2.2f * d, ty - 3.6f * d)
            lineTo(tx - 0.8f * d, ty + 3.4f * d)
            close()
        }
        canvas.drawPath(head, p)
        label.color = if (isEnabled) Vintage.LENS_INK else 0xFF8A8577.toInt()
        canvas.drawText(caption, cx, height - 2 * d, label)
        drawFocus(canvas)
    }
}

/** Rectangular bevelled push key for the bottom plate, with a drawn glyph and engraved caption. */
class MechanicalButtonView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : MechanicalControl(context, attrs) {
    enum class Glyph { REEL, CAMERA, GEAR }

    var glyph = Glyph.REEL
        set(v) { field = v; invalidate() }
    var caption = ""
        set(v) { field = v; contentDescription = v; invalidate() }
    /** Latched keys stay visually down (used by the log toggle). */
    var latched = false
        set(v) { field = v; invalidate() }

    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val label = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Vintage.SERIF; textSize = 10 * d; letterSpacing = 0.22f; textAlign = Paint.Align.CENTER }

    // Redrawn only while a press animates or the latch / enabled state changes.
    @SuppressLint("DrawAllocation")
    override fun onDraw(canvas: Canvas) {
        val down = max(press, if (latched) 0.7f else 0f)
        val w = width.toFloat()
        val h = height.toFloat()
        val well = RectF(4 * d, 4 * d, w - 4 * d, h - 4 * d)
        val rad = 7 * d
        // recess cut into the plate
        p.shader = LinearGradient(0f, well.top, 0f, well.bottom, 0xFF2A2E33.toInt(), 0xFF4A5057.toInt(), Shader.TileMode.CLAMP)
        canvas.drawRoundRect(well, rad, rad, p)
        Vintage.bevel(canvas, well, rad, 1.3f * d, Color.argb(220, 255, 255, 255), Color.argb(200, 0, 0, 0), inset = true)
        // key cap
        val inset = 3.5f * d
        val off = down * 2.4f * d
        val key = RectF(well.left + inset, well.top + inset + off, well.right - inset, well.bottom - inset - (1 - down) * 1.6f * d + off * 0.3f)
        p.shader = LinearGradient(0f, key.top, 0f, key.bottom,
            if (down > 0.5f) intArrayOf(0xFF8E959E.toInt(), 0xFFB5BBC2.toInt(), 0xFFC9CED3.toInt())
            else intArrayOf(0xFFEEF0F2.toInt(), 0xFFB9BFC6.toInt(), 0xFF8E959E.toInt()),
            null, Shader.TileMode.CLAMP)
        canvas.drawRoundRect(key, rad * 0.8f, rad * 0.8f, p)
        // horizontal brushing on the cap
        p.shader = null
        p.strokeWidth = max(1f, 0.4f * d)
        var y = key.top + d
        var i = 0
        while (y < key.bottom - d) {
            p.color = if (i++ % 3 == 0) Color.argb(26, 255, 255, 255) else Color.argb(14, 0, 0, 0)
            canvas.drawLine(key.left + 3 * d, y, key.right - 3 * d, y, p)
            y += 1.3f * d
        }
        Vintage.bevel(canvas, key, rad * 0.8f, 1.6f * d,
            Color.argb((235 * (1 - down * 0.6f)).toInt(), 255, 255, 255), Color.argb(200, 30, 33, 37))
        // glyph
        val gx = key.centerX()
        val gy = key.top + key.height() * 0.42f
        val gs = min(key.width(), key.height()) * 0.26f
        val ink = when {
            !isEnabled -> 0xFF8A9098.toInt()
            glyph == Glyph.CAMERA -> Vintage.SIGNAL_RED
            else -> 0xFF2E3237.toInt()
        }
        drawGlyph(canvas, gx, gy, gs, ink)
        label.color = 0xFF3A3F45.toInt()
        Vintage.engravedText(canvas, caption, gx, key.bottom - 8 * d, label, 0.7f * d, 0xFF3A3F45.toInt())
        if (latched) {
            p.color = Vintage.LED_AMBER
            canvas.drawCircle(key.right - 9 * d, key.top + 9 * d, 2.4f * d, p)
        }
        drawFocus(canvas)
    }

    private fun drawGlyph(c: Canvas, cx: Float, cy: Float, s: Float, ink: Int) {
        p.shader = null
        // light cut below the glyph for an embossed look
        for (pass in 0..1) {
            val dy = if (pass == 0) 0.9f * d else 0f
            p.color = if (pass == 0) Color.argb(150, 255, 255, 255) else ink
            when (glyph) {
                Glyph.REEL -> {
                    p.style = Paint.Style.FILL
                    c.drawCircle(cx, cy + dy, s, p)
                    if (pass == 1) {
                        p.color = 0xFFD5D9DE.toInt()
                        for (k in 0 until 5) {
                            val a = (k * 72 - 90) * PI / 180
                            c.drawCircle(cx + cos(a).toFloat() * s * 0.55f, cy + sin(a).toFloat() * s * 0.55f, s * 0.2f, p)
                        }
                        c.drawCircle(cx, cy, s * 0.14f, p)
                        p.color = ink
                        p.style = Paint.Style.STROKE
                        p.strokeWidth = s * 0.16f
                        c.drawLine(cx, cy + s, cx + s * 1.5f, cy + s, p)
                        p.style = Paint.Style.FILL
                    }
                }
                Glyph.CAMERA -> {
                    p.style = Paint.Style.FILL
                    val body = RectF(cx - s * 1.35f, cy - s * 0.7f + dy, cx + s * 1.35f, cy + s * 0.85f + dy)
                    c.drawRoundRect(body, s * 0.22f, s * 0.22f, p)
                    c.drawRect(cx + s * 0.45f, cy - s * 1.0f + dy, cx + s * 0.95f, cy - s * 0.65f + dy, p)
                    c.drawRect(cx - s * 1.1f, cy - s * 0.95f + dy, cx - s * 0.7f, cy - s * 0.65f + dy, p)
                    if (pass == 1) {
                        p.color = 0xFFE8E2D6.toInt()
                        c.drawCircle(cx, cy + s * 0.08f, s * 0.6f, p)
                        p.color = 0xFF1A1B1E.toInt()
                        c.drawCircle(cx, cy + s * 0.08f, s * 0.44f, p)
                        p.color = Color.argb(160, 255, 255, 255)
                        c.drawCircle(cx - s * 0.15f, cy - s * 0.08f, s * 0.12f, p)
                        p.color = 0xFFE8E2D6.toInt()
                        c.drawRect(cx - s * 1.15f, cy - s * 0.45f, cx - s * 0.75f, cy - s * 0.2f, p)
                    }
                }
                Glyph.GEAR -> {
                    p.style = Paint.Style.FILL
                    val path = Path()
                    val teeth = 8
                    for (k in 0 until teeth * 2) {
                        val a = k * PI / teeth
                        val rr = if (k % 2 == 0) s * 1.08f else s * 0.82f
                        val a0 = a - PI / teeth / 2
                        val a1 = a + PI / teeth / 2
                        val x0 = cx + cos(a0).toFloat() * rr
                        val y0 = cy + dy + sin(a0).toFloat() * rr
                        if (k == 0) path.moveTo(x0, y0) else path.lineTo(x0, y0)
                        path.lineTo(cx + cos(a1).toFloat() * rr, cy + dy + sin(a1).toFloat() * rr)
                    }
                    path.close()
                    c.drawPath(path, p)
                    if (pass == 1) {
                        p.color = 0xFFD5D9DE.toInt()
                        c.drawCircle(cx, cy, s * 0.36f, p)
                    }
                }
            }
        }
    }
}

/**
 * Retro technical "tape" card: a dark film strip with sprocket holes on both edges.
 * Holds the receipt and the live log (child views come from the layout).
 */
class TapeCardView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {
    private val d = resources.displayMetrics.density
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)

    init {
        orientation = VERTICAL
        setWillNotDraw(false)
        val side = (26 * d).toInt()
        setPadding(side, (14 * d).toInt(), side, (14 * d).toInt())
    }

    // The card grows with the log, so it is drawn live, but without allocating per frame.
    private val bounds = RectF()
    private val edge = RectF()
    private val hole = RectF()
    private var filmShader: Shader? = null
    private val frame = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 1.4f * d }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        val wf = w.toFloat()
        val hf = h.toFloat()
        bounds.set(0f, 0f, wf, hf)
        val half = frame.strokeWidth / 2f
        edge.set(half, half, wf - half, hf - half)
        filmShader = LinearGradient(0f, 0f, wf, 0f, intArrayOf(0xFF100D09.toInt(), 0xFF1E1810.toInt(), 0xFF100D09.toInt()), null, Shader.TileMode.CLAMP)
        frame.shader = LinearGradient(0f, 0f, wf, hf,
            intArrayOf(Color.argb(70, 255, 230, 190), Color.argb(70, 255, 230, 190), Color.argb(200, 0, 0, 0)),
            floatArrayOf(0f, 0.35f, 1f), Shader.TileMode.CLAMP)
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        val rad = 6 * d
        p.shader = filmShader
        canvas.drawRoundRect(bounds, rad, rad, p)
        p.shader = null
        // sprocket holes on both edges
        val hw = 9 * d
        val hh = 6.5f * d
        var y = 8 * d
        while (y + hh < h - 6 * d) {
            for (side in 0..1) {
                val x = if (side == 0) 8.5f * d else w - 8.5f * d - hw
                hole.set(x, y, x + hw, y + hh)
                p.color = 0xFF050403.toInt()
                canvas.drawRoundRect(hole, 1.6f * d, 1.6f * d, p)
                p.color = Color.argb(40, 255, 220, 160)
                canvas.drawRect(hole.left, hole.bottom - 0.8f * d, hole.right, hole.bottom, p)
            }
            y += 13 * d
        }
        // edge lines and frame
        p.color = Color.argb(70, 255, 181, 71)
        canvas.drawRect(22 * d, 0f, 22.8f * d, h, p)
        canvas.drawRect(w - 22.8f * d, 0f, w - 22 * d, h, p)
        canvas.drawRoundRect(edge, rad, rad, frame)
    }
}
