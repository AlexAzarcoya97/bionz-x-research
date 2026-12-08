package com.bionz.a7m3loader

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.util.AttributeSet
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * The central lens and main trigger.
 *
 * - Outer machined ring with a 360° graduated scale: one major tick per block, lit
 *   progressively as blocks are sent (44 for the v4 pack).
 * - Knurled grip band, then a matte black ring engraved "ILCE-7M3 • FW 4.04" / "RAM INJECTION".
 * - A convex glass element (layered magenta / violet / amber RadialGradients) that is the
 *   touch target: it sinks while pressed and springs back on release, and shows the action.
 */
class LensTriggerView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private val d = resources.displayMetrics.density
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val tick = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeCap = Paint.Cap.ROUND }
    private val ink = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Vintage.SERIF; color = Vintage.LENS_INK; textAlign = Paint.Align.CENTER; letterSpacing = 0.18f
    }
    private val scaleNum = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Vintage.SERIF; color = 0xFF2F343A.toInt(); textAlign = Paint.Align.CENTER
    }
    private val action = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Vintage.SERIF; color = Color.WHITE; textAlign = Paint.Align.CENTER; letterSpacing = 0.12f
    }
    private val sub = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Vintage.MONO_BOLD; textAlign = Paint.Align.CENTER; letterSpacing = 0.05f
    }

    /** Colour of the lit scale and the status line: in progress, loaded, or loaded with a warning. */
    enum class Tone { NORMAL, SUCCESS, WARNING }

    private val topEngraving = context.getString(R.string.lens_engraving_top)
    private val bottomEngraving = context.getString(R.string.lens_engraving_bottom)

    private var label = ""
    private var subLabel = ""
    private var done = 0
    private var total = TICKS
    private var shownLit = 0f
    private var press = 0f
    private var pressed = false
    private var tone = Tone.NORMAL
    private val focusRing = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; color = Vintage.TAPE_AMBER }
    private var litAnim: ValueAnimator? = null
    private var pressAnim: ValueAnimator? = null

    init {
        isClickable = true
        isFocusable = true
    }

    /** Main action text (INJECT / CONTINUE / DONE …) and a small status line under it. */
    fun setAction(text: String, status: String, tone: Tone) {
        if (text == label && status == subLabel && tone == this.tone) return
        label = text
        subLabel = status
        this.tone = tone
        contentDescription = if (status.isEmpty()) text else "$text, $status"
        invalidate()
    }

    override fun getAccessibilityClassName(): CharSequence = android.widget.Button::class.java.name

    override fun onFocusChanged(gainFocus: Boolean, direction: Int, previouslyFocusedRect: Rect?) {
        super.onFocusChanged(gainFocus, direction, previouslyFocusedRect)
        invalidate()
    }

    fun setProgress(blocksDone: Int, blocksTotal: Int) {
        total = blocksTotal.coerceAtLeast(1)
        done = blocksDone.coerceIn(0, total)
        val target = done * TICKS.toFloat() / total
        if (target == shownLit && litAnim?.isRunning != true) return
        if (!isAttachedToWindow) { shownLit = target; invalidate(); return }
        litAnim?.cancel()
        litAnim = ValueAnimator.ofFloat(shownLit, target).apply {
            duration = 220
            addUpdateListener { shownLit = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val maxSide = (340 * d).toInt()
        val avail = MeasureSpec.getSize(widthMeasureSpec)
        val side = if (MeasureSpec.getMode(widthMeasureSpec) == MeasureSpec.UNSPECIFIED) maxSide else min(avail, maxSide)
        setMeasuredDimension(side, side)
    }

    private val cx get() = width / 2f
    private val cy get() = height / 2f
    private val radius get() = min(width, height) / 2f - 6 * d
    private val glassR get() = radius * 0.50f

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!isEnabled) return false
        val dx = event.x - cx
        val dy = event.y - cy
        val inGlass = dx * dx + dy * dy <= glassR * glassR * 1.1f
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!inGlass) return false
                pressed = true
                animatePress(1f, 80, DecelerateInterpolator())
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (pressed && !inGlass) { pressed = false; animatePress(0f, 160, DecelerateInterpolator()) }
                return true
            }
            MotionEvent.ACTION_UP -> {
                val fire = pressed
                pressed = false
                animatePress(0f, 340, OvershootInterpolator(3f))
                if (fire) {
                    performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                    performClick()
                }
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                pressed = false
                animatePress(0f, 160, DecelerateInterpolator())
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()

    private fun animatePress(to: Float, ms: Long, interp: android.animation.TimeInterpolator) {
        pressAnim?.cancel()
        pressAnim = ValueAnimator.ofFloat(press, to).apply {
            duration = ms
            interpolator = interp
            addUpdateListener { press = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onDetachedFromWindow() {
        litAnim?.cancel()
        pressAnim?.cancel()
        super.onDetachedFromWindow()
    }

    /** Static rings (shadow, machined ring, knurl, engraved ring) cached per size; ticks and glass stay live. */
    private var ringCache: Bitmap? = null

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        ringCache?.recycle()
        ringCache = null
        if (w > 0 && h > 0) {
            ringCache = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { drawStaticRings(Canvas(it)) }
            buildGlassShaders()
        }
    }

    override fun onDraw(canvas: Canvas) {
        val cache = ringCache ?: return
        canvas.drawBitmap(cache, 0f, 0f, null)
        drawScale(canvas, cx, cy, radius)
        drawGlass(canvas, cx, cy)
        if (isFocused) {
            focusRing.strokeWidth = 2.5f * d
            canvas.drawCircle(cx, cy, glassR * 1.13f, focusRing)
        }
    }

    private fun drawStaticRings(canvas: Canvas) {
        val r = radius
        val x = cx
        val y = cy
        p.style = Paint.Style.FILL

        // shadow cast on the leather
        p.shader = RadialGradient(x, y + r * 0.06f, r * 1.12f,
            intArrayOf(Color.argb(200, 0, 0, 0), Color.argb(90, 0, 0, 0), Color.TRANSPARENT),
            floatArrayOf(0.82f, 0.92f, 1f), Shader.TileMode.CLAMP)
        canvas.drawCircle(x, y, r * 1.12f, p)

        // outer machined ring (conical brushing via SweepGradient)
        p.shader = SweepGradient(x, y,
            intArrayOf(0xFFE4E7EA.toInt(), 0xFF8E959E.toInt(), 0xFFD8DCE0.toInt(), 0xFF7A8189.toInt(),
                0xFFC8CDD2.toInt(), 0xFF8E959E.toInt(), 0xFFE4E7EA.toInt()), null)
        canvas.drawCircle(x, y, r, p)
        p.shader = LinearGradient(x - r, y - r, x + r, y + r,
            intArrayOf(Color.argb(90, 255, 255, 255), Color.TRANSPARENT, Color.argb(90, 0, 0, 0)), null, Shader.TileMode.CLAMP)
        canvas.drawCircle(x, y, r, p)
        p.shader = null
        ringStroke(canvas, x, y, r - 0.8f * d, 1.6f * d, Color.argb(200, 255, 255, 255), Color.argb(200, 20, 22, 26))

        // knurled grip band
        val kOuter = r * 0.80f
        val kInner = r * 0.735f
        p.color = 0xFF1C1E21.toInt()
        canvas.drawCircle(x, y, kOuter, p)
        tick.strokeWidth = 1.1f * d
        val knurls = 120
        for (i in 0 until knurls) {
            val a = (i * 2 * PI / knurls).toFloat()
            tick.color = if (i % 2 == 0) Color.argb(70, 255, 255, 255) else Color.argb(160, 0, 0, 0)
            canvas.drawLine(x + cos(a) * kInner, y + sin(a) * kInner, x + cos(a) * kOuter, y + sin(a) * kOuter, tick)
        }
        ringStroke(canvas, x, y, kOuter, 1.2f * d, Color.argb(120, 0, 0, 0), Color.argb(90, 255, 255, 255))

        // inner engraved black ring
        val iOuter = kInner
        p.shader = RadialGradient(x, y - r * 0.2f, iOuter * 1.2f, 0xFF26282C.toInt(), 0xFF0C0D0F.toInt(), Shader.TileMode.CLAMP)
        canvas.drawCircle(x, y, iOuter, p)
        p.shader = null
        ringStroke(canvas, x, y, iOuter - 0.6f * d, 1.2f * d, Color.argb(70, 255, 255, 255), Color.argb(200, 0, 0, 0))
        val textR = (iOuter + glassR) / 2f
        ink.textSize = r * 0.072f
        val off = ink.textSize * 0.35f
        val top = Path().apply { addArc(RectF(x - textR, y - textR, x + textR, y + textR), 180f, 180f) }
        canvas.drawTextOnPath(topEngraving, top, 0f, off, ink)
        val bottomR = textR + ink.textSize * 0.7f
        val bottom = Path().apply { addArc(RectF(x - bottomR, y - bottomR, x + bottomR, y + bottomR), 180f, -180f) }
        canvas.drawTextOnPath(bottomEngraving, bottom, 0f, off, ink)
        // red index dot
        p.color = Vintage.SIGNAL_RED
        canvas.drawCircle(x - textR, y, r * 0.018f, p)
        canvas.drawCircle(x + textR, y, r * 0.018f, p)

    }

    private fun drawScale(c: Canvas, x: Float, y: Float, r: Float) {
        val outer = r * 0.965f
        val majorIn = r * 0.865f
        val minorIn = r * 0.905f
        val lit = shownLit
        for (i in 0 until TICKS * 2) {
            val major = i % 2 == 0
            val idx = i / 2f
            val a = (-PI / 2 + i * PI / TICKS).toFloat()
            val inner = if (major) majorIn else minorIn
            val on = idx < lit
            val x0 = x + cos(a) * inner
            val y0 = y + sin(a) * inner
            val x1 = x + cos(a) * outer
            val y1 = y + sin(a) * outer
            if (on) {
                val glowCol = when (tone) {
                    Tone.SUCCESS -> Vintage.LED_GREEN
                    Tone.WARNING -> Vintage.LED_RED
                    Tone.NORMAL -> Vintage.TAPE_AMBER
                }
                tick.color = Vintage.alpha(glowCol, 70)
                tick.strokeWidth = (if (major) 5.2f else 3.6f) * d
                c.drawLine(x0, y0, x1, y1, tick)
                tick.color = toneInk(0xFFFFE2A8.toInt())
                tick.strokeWidth = (if (major) 2.2f else 1.3f) * d
                c.drawLine(x0, y0, x1, y1, tick)
            } else {
                tick.color = Color.argb(150, 255, 255, 255)
                tick.strokeWidth = (if (major) 1.8f else 1.0f) * d
                c.drawLine(x0 + d * 0.5f, y0 + d * 0.7f, x1 + d * 0.5f, y1 + d * 0.7f, tick)
                tick.color = 0xFF2F343A.toInt()
                c.drawLine(x0, y0, x1, y1, tick)
            }
        }
        // numerals at 0, 11, 22, 33 blocks (scaled to the real total)
        scaleNum.textSize = r * 0.06f
        for (q in 0 until 4) {
            val a = (-PI / 2 + q * PI / 2).toFloat()
            val nx = x + cos(a) * (r * 0.835f)
            val ny = y + sin(a) * (r * 0.835f) + scaleNum.textSize * 0.36f
            val value = (q * total / 4f).roundToInt()
            Vintage.engravedText(c, value.toString(), nx, ny, scaleNum, 0.6f * d, 0xFF2F343A.toInt())
        }
    }

    // Glass shaders are built once per size around the origin; drawGlass translates and scales
    // the canvas for the press animation, so no shader is allocated per frame.
    private val glassPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var retainShader: Shader? = null
    private var glassLayers: List<Shader> = emptyList()
    private var highlightShader: Shader? = null
    private var glintShader: Shader? = null
    private var rimShader: Shader? = null
    private val highlightOval = RectF()

    private fun buildGlassShaders() {
        val g = glassR
        retainShader = LinearGradient(-g, -g, g, g,
            intArrayOf(0xFFDDE1E5.toInt(), 0xFF6E757D.toInt(), 0xFF2C3035.toInt()), null, Shader.TileMode.CLAMP)
        glassLayers = listOf(
            // base: deep coated glass
            RadialGradient(0f, 0f, g, intArrayOf(0xFF1A1030.toInt(), 0xFF0B0716.toInt(), 0xFF030205.toInt()),
                floatArrayOf(0f, 0.7f, 1f), Shader.TileMode.CLAMP),
            // magenta coating bloom (lower right)
            RadialGradient(g * 0.35f, g * 0.38f, g * 0.85f,
                intArrayOf(Color.argb(190, 214, 36, 132), Color.argb(70, 160, 20, 120), Color.TRANSPARENT),
                floatArrayOf(0f, 0.45f, 1f), Shader.TileMode.CLAMP),
            // violet coating (upper left)
            RadialGradient(-g * 0.32f, -g * 0.25f, g * 0.9f,
                intArrayOf(Color.argb(170, 118, 72, 230), Color.argb(50, 80, 50, 200), Color.TRANSPARENT),
                floatArrayOf(0f, 0.5f, 1f), Shader.TileMode.CLAMP),
            // amber crescent reflection
            RadialGradient(-g * 0.05f, g * 0.62f, g * 0.55f,
                intArrayOf(Color.argb(150, 255, 176, 0), Color.TRANSPARENT), null, Shader.TileMode.CLAMP),
        )
        highlightShader = RadialGradient(-g * 0.38f, -g * 0.42f, g * 0.42f,
            intArrayOf(Color.argb(210, 255, 255, 255), Color.argb(40, 255, 255, 255), Color.TRANSPARENT),
            floatArrayOf(0f, 0.5f, 1f), Shader.TileMode.CLAMP)
        glintShader = RadialGradient(g * 0.42f, g * 0.5f, g * 0.16f,
            Color.argb(130, 255, 240, 220), Color.TRANSPARENT, Shader.TileMode.CLAMP)
        rimShader = RadialGradient(0f, 0f, g, intArrayOf(Color.TRANSPARENT, Color.TRANSPARENT, Color.BLACK),
            floatArrayOf(0f, 0.8f, 1f), Shader.TileMode.CLAMP)
        highlightOval.set(-g * 0.8f, -g * 0.82f, g * 0.02f, -g * 0.08f)
    }

    private fun drawGlass(c: Canvas, x: Float, y0: Float) {
        val sink = press
        val gr = glassR * (1f - 0.035f * sink)
        val y = y0 + sink * 2.2f * d
        val g = glassR
        val gp = glassPaint
        gp.style = Paint.Style.FILL
        gp.alpha = 255
        // retaining ring (does not move)
        c.save()
        c.translate(x, y0)
        gp.shader = retainShader
        c.drawCircle(0f, 0f, g * 1.07f, gp)
        gp.shader = null
        gp.color = 0xFF050507.toInt()
        c.drawCircle(0f, 0f, g * 1.01f, gp)
        c.restore()

        // the glass element sinks and shrinks slightly while pressed
        c.save()
        c.translate(x, y)
        val k = gr / g
        c.scale(k, k)
        gp.color = Color.BLACK
        for (layer in glassLayers) {
            gp.shader = layer
            c.drawCircle(0f, 0f, g, gp)
        }
        // internal element reflections
        gp.shader = null
        gp.style = Paint.Style.STROKE
        gp.strokeWidth = 1f * d / k
        for ((r, a) in REFLECTIONS) {
            gp.color = Color.argb(a, 255, 210, 240)
            c.drawCircle(g * 0.04f, g * 0.06f, g * r, gp)
        }
        gp.style = Paint.Style.FILL
        gp.color = Color.BLACK
        // convex specular highlights (dim as it sinks)
        gp.alpha = (255 * (1f - sink * 0.55f)).toInt().coerceIn(0, 255)
        gp.shader = highlightShader
        c.drawOval(highlightOval, gp)
        gp.shader = glintShader
        c.drawCircle(g * 0.42f, g * 0.5f, g * 0.16f, gp)
        // rim: darker edge, deeper while pressed
        gp.alpha = (120 + 90 * sink).toInt().coerceIn(0, 255)
        gp.shader = rimShader
        c.drawCircle(0f, 0f, g, gp)
        gp.shader = null
        gp.alpha = 255
        c.restore()

        // action text
        val enabledAlpha = if (isEnabled || tone != Tone.NORMAL) 255 else 150
        action.textSize = gr * 0.25f
        action.alpha = enabledAlpha
        action.setShadowLayer(4 * d, 0f, 1.5f * d, Color.argb(200, 0, 0, 0))
        val fit = gr * 1.55f
        val w = action.measureText(label)
        if (w > fit) action.textSize *= fit / w
        val ty = y + action.textSize * 0.32f - (if (subLabel.isEmpty()) 0f else gr * 0.08f)
        c.drawText(label, x, ty, action)
        if (subLabel.isNotEmpty()) {
            sub.textSize = gr * 0.12f
            sub.color = if (tone == Tone.NORMAL) Vintage.alpha(0xFFFFE2A8.toInt(), enabledAlpha) else toneInk(0)
            sub.setShadowLayer(3 * d, 0f, 1f * d, Color.argb(200, 0, 0, 0))
            c.drawText(subLabel, x, ty + gr * 0.26f, sub)
        }
    }

    private fun toneInk(normal: Int): Int = when (tone) {
        Tone.SUCCESS -> 0xFFB8FFC8.toInt()
        Tone.WARNING -> 0xFFFFB4A8.toInt()
        Tone.NORMAL -> normal
    }

    private fun ringStroke(c: Canvas, x: Float, y: Float, r: Float, w: Float, light: Int, dark: Int) {
        p.style = Paint.Style.STROKE
        p.strokeWidth = w
        p.shader = LinearGradient(x - r, y - r, x + r, y + r, light, dark, Shader.TileMode.CLAMP)
        c.drawCircle(x, y, r, p)
        p.shader = null
        p.style = Paint.Style.FILL
    }

    private companion object {
        /** Number of major ticks on the scale; the progress fraction is mapped onto them. */
        const val TICKS = 44
        val REFLECTIONS = listOf(0.82f to 40, 0.62f to 30, 0.4f to 26)
    }
}
