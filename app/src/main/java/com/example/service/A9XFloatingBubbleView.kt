package com.example.service

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Shader
import android.graphics.SweepGradient
import android.graphics.Typeface
import android.view.View
import android.view.animation.LinearInterpolator
import androidx.core.content.res.ResourcesCompat
import com.example.R
import com.example.python.RunnerStatus
import kotlin.math.cos
import kotlin.math.sin

/**
 * Custom Canvas view rendering the A9X floating overlay emblem matching the A9X logo:
 * - Continuously spinning multi-color RGB sweep ring
 * - Deep dark obsidian inner disc with bold "A9X" typography and glowing amber dot
 * - In VIP mode: amplified power aura and delicate cascading color micro-droplets
 */
class A9XFloatingBubbleView(context: Context) : View(context) {

  private val density = context.resources.displayMetrics.density
  private fun dpF(v: Float): Float = v * density
  private fun spF(v: Float): Float = v * context.resources.displayMetrics.scaledDensity

  val bubbleWidthPx: Int = dpF(60f).toInt()
  val bubbleHeightPx: Int = dpF(78f).toInt()
  private val ringOuterRadiusPx: Float = dpF(25f)
  private val ringStrokePx: Float = dpF(4.4f)
  private val centerYOffsetPx: Float = dpF(30f)

  private var isVipMode: Boolean = false
  private var isDimmedMode: Boolean = false
  private var runnerStatus: RunnerStatus = RunnerStatus.IDLE

  private var spinAngle: Float = 0f
  private var rainPhase: Float = 0f
  private var isAttachedAndVisible: Boolean = false

  private val sweepMatrix = Matrix()
  private var ringShader: SweepGradient? = null
  private var vipRingShader: SweepGradient? = null
  private var outerHaloShader: RadialGradient? = null
  private var vipHaloShader: RadialGradient? = null
  private var shaderCx: Float = -1f
  private var shaderCy: Float = -1f

  private val ringGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
  }
  private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeCap = Paint.Cap.ROUND
  }
  private val outerAuraPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val innerDiscPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
    color = Color.parseColor("#0B121C")
  }
  private val innerBevelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeWidth = dpF(1.1f)
    color = Color.parseColor("#3394A3B8")
  }
  private val a9xTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    color = Color.parseColor("#F8FAFC")
    textAlign = Paint.Align.CENTER
    textSize = spF(13.8f)
    letterSpacing = 0.04f
    typeface = try {
      ResourcesCompat.getFont(context, R.font.space_grotesk) ?: Typeface.DEFAULT_BOLD
    } catch (_: Exception) {
      Typeface.DEFAULT_BOLD
    }
  }
  private val dotHaloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
    color = Color.parseColor("#FBBF24")
  }
  private val dropletPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
    strokeCap = Paint.Cap.ROUND
  }
  private val dropletTipPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }

  private val spinAnimator = ValueAnimator.ofFloat(0f, 360f).apply {
    duration = 2800L
    repeatCount = ValueAnimator.INFINITE
    repeatMode = ValueAnimator.RESTART
    interpolator = LinearInterpolator()
    addUpdateListener { anim ->
      spinAngle = anim.animatedValue as Float
      invalidate()
    }
  }

  private val rainAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
    duration = 2600L
    repeatCount = ValueAnimator.INFINITE
    repeatMode = ValueAnimator.RESTART
    interpolator = LinearInterpolator()
    addUpdateListener { anim ->
      rainPhase = anim.animatedValue as Float
      if (isVipMode && !isDimmedMode) {
        invalidate()
      }
    }
  }

  init {
    isClickable = true
    isFocusable = false
  }

  fun setVipMode(vip: Boolean) {
    if (isVipMode == vip) return
    isVipMode = vip
    spinAnimator.duration = if (vip) 2100L else 2800L
    updateAnimatorsState()
    invalidate()
  }

  fun setDimmed(dimmed: Boolean) {
    if (isDimmedMode == dimmed) return
    isDimmedMode = dimmed
    updateAnimatorsState()
    invalidate()
  }

  fun setStatus(status: RunnerStatus) {
    if (runnerStatus == status) return
    runnerStatus = status
    invalidate()
  }

  fun resumeAnim() {
    isAttachedAndVisible = true
    updateAnimatorsState()
  }

  fun pauseAnim() {
    isAttachedAndVisible = false
    spinAnimator.pause()
    rainAnimator.pause()
  }

  private fun updateAnimatorsState() {
    if (!isAttachedAndVisible || visibility != VISIBLE) {
      spinAnimator.pause()
      rainAnimator.pause()
      return
    }
    if (!spinAnimator.isStarted) {
      spinAnimator.start()
    } else if (spinAnimator.isPaused) {
      spinAnimator.resume()
    }
    if (isVipMode && !isDimmedMode) {
      if (!rainAnimator.isStarted) {
        rainAnimator.start()
      } else if (rainAnimator.isPaused) {
        rainAnimator.resume()
      }
    } else {
      rainAnimator.pause()
    }
  }

  override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
    setMeasuredDimension(bubbleWidthPx, bubbleHeightPx)
  }

  override fun onAttachedToWindow() {
    super.onAttachedToWindow()
    isAttachedAndVisible = visibility == VISIBLE
    updateAnimatorsState()
  }

  override fun onDetachedFromWindow() {
    isAttachedAndVisible = false
    spinAnimator.cancel()
    rainAnimator.cancel()
    super.onDetachedFromWindow()
  }

  override fun onVisibilityChanged(changedView: View, visibility: Int) {
    super.onVisibilityChanged(changedView, visibility)
    isAttachedAndVisible = visibility == VISIBLE && isAttachedToWindow
    updateAnimatorsState()
  }

  private fun ensureShaders(cx: Float, cy: Float) {
    if (shaderCx == cx && shaderCy == cy && ringShader != null) return
    shaderCx = cx
    shaderCy = cy

    val standardColors = intArrayOf(
      Color.parseColor("#00F260"),
      Color.parseColor("#D4FC35"),
      Color.parseColor("#FF9F1C"),
      Color.parseColor("#FF2A6D"),
      Color.parseColor("#C026D3"),
      Color.parseColor("#38BDF8"),
      Color.parseColor("#00F260"),
    )
    ringShader = SweepGradient(cx, cy, standardColors, null)

    val vipColors = intArrayOf(
      Color.parseColor("#FFE599"),
      Color.parseColor("#FFD166"),
      Color.parseColor("#00F59B"),
      Color.parseColor("#00E5FF"),
      Color.parseColor("#A855F7"),
      Color.parseColor("#FF2A6D"),
      Color.parseColor("#FFE599"),
    )
    vipRingShader = SweepGradient(cx, cy, vipColors, null)

    val auraRadius = ringOuterRadiusPx + dpF(5.5f)
    outerHaloShader = RadialGradient(
      cx,
      cy,
      auraRadius,
      intArrayOf(
        Color.parseColor("#4422D3EE"),
        Color.parseColor("#2200F260"),
        Color.TRANSPARENT,
      ),
      floatArrayOf(0.55f, 0.82f, 1f),
      Shader.TileMode.CLAMP,
    )
    vipHaloShader = RadialGradient(
      cx,
      cy,
      auraRadius,
      intArrayOf(
        Color.parseColor("#70FFD166"),
        Color.parseColor("#44EC4899"),
        Color.TRANSPARENT,
      ),
      floatArrayOf(0.50f, 0.82f, 1f),
      Shader.TileMode.CLAMP,
    )
  }

  override fun onDraw(canvas: Canvas) {
    super.onDraw(canvas)
    val cx = width / 2f
    val cy = centerYOffsetPx
    ensureShaders(cx, cy)

    // 1. Subtle outer aura (amplified when VIP or running)
    outerAuraPaint.shader = if (isVipMode) vipHaloShader else outerHaloShader
    outerAuraPaint.alpha = when {
      isDimmedMode -> 90
      isVipMode -> 235
      runnerStatus == RunnerStatus.RUNNING -> 200
      else -> 140
    }
    canvas.drawCircle(cx, cy, ringOuterRadiusPx + dpF(5f), outerAuraPaint)

    // 2. Gentle VIP cascading color micro-droplets (1-2 delicate drops drifting below ring)
    if (isVipMode && !isDimmedMode) {
      drawVipColorRain(canvas, cx, cy)
    }

    // 3. Rotating rainbow RGB outer ring
    val activeSweep = if (isVipMode) vipRingShader else ringShader
    if (activeSweep != null) {
      sweepMatrix.setRotate(spinAngle, cx, cy)
      activeSweep.setLocalMatrix(sweepMatrix)
    }

    val ringRadius = ringOuterRadiusPx - ringStrokePx * 0.5f
    ringGlowPaint.shader = activeSweep
    ringGlowPaint.strokeWidth = ringStrokePx + dpF(if (isVipMode) 3.2f else 2.2f)
    ringGlowPaint.alpha = if (isVipMode) 110 else 72
    canvas.drawCircle(cx, cy, ringRadius, ringGlowPaint)

    ringPaint.shader = activeSweep
    ringPaint.strokeWidth = ringStrokePx
    ringPaint.alpha = 255
    canvas.drawCircle(cx, cy, ringRadius, ringPaint)

    // 4. Dark obsidian inner disc matching screenshot
    val innerRadius = ringOuterRadiusPx - ringStrokePx + dpF(0.6f)
    canvas.drawCircle(cx, cy, innerRadius, innerDiscPaint)
    canvas.drawCircle(cx, cy, innerRadius - dpF(0.6f), innerBevelPaint)

    // 5. Crisp white bold "A9X" text slightly above center
    val textMetrics = a9xTextPaint.fontMetrics
    val baselineAdjust = -(textMetrics.ascent + textMetrics.descent) / 2f
    canvas.drawText("A9X", cx, cy - dpF(4.2f) + baselineAdjust, a9xTextPaint)

    // 6. Glowing amber/gold dot centered directly below A9X
    val dotCenterY = cy + dpF(9.8f)
    val dotColor = when (runnerStatus) {
      RunnerStatus.ERROR -> Color.parseColor("#FB7185")
      RunnerStatus.RUNNING -> Color.parseColor("#34D399")
      else -> Color.parseColor("#FBBF24")
    }
    dotPaint.color = if (isVipMode && runnerStatus == RunnerStatus.IDLE) {
      Color.parseColor("#FFD166")
    } else {
      dotColor
    }
    val pulse = if (isVipMode || runnerStatus == RunnerStatus.RUNNING) {
      0.85f + 0.25f * sin(rainPhase * (2f * Math.PI.toFloat()))
    } else {
      1f
    }
    dotHaloPaint.color = dotPaint.color
    dotHaloPaint.alpha = if (isVipMode) 88 else 52
    canvas.drawCircle(cx, dotCenterY, dpF(5.2f) * pulse, dotHaloPaint)
    canvas.drawCircle(cx, dotCenterY, dpF(3.3f), dotPaint)
  }

  private fun drawVipColorRain(canvas: Canvas, cx: Float, cy: Float) {
    // 2 sparse, staggered micro-droplets sliding gently out from top/bottom arc & fading fast
    val dropSpecs = arrayOf(
      Triple(-dpF(6.5f), 0.00f, Color.parseColor("#00E5FF") to Color.parseColor("#FFD166")),
      Triple(dpF(7.2f), 0.52f, Color.parseColor("#EC4899") to Color.parseColor("#00F59B")),
    )
    val bottomEdgeY = cy + ringOuterRadiusPx - dpF(2.5f)
    val maxTravel = (height - bottomEdgeY - dpF(4f)).coerceAtLeast(dpF(10f))

    for ((xOffset, phaseShift, colorPair) in dropSpecs) {
      val localT = (rainPhase + phaseShift) % 1f
      // Visible only during 0.08..0.68 so droplets appear intermittently ("মাঝেমধ্যে এক দুইটা")
      if (localT < 0.08f || localT > 0.72f) continue
      val p = (localT - 0.08f) / 0.64f
      val alphaFactor = when {
        p < 0.22f -> p / 0.22f
        p > 0.65f -> (1f - p) / 0.35f
        else -> 1f
      }.coerceIn(0f, 1f)

      val dropX = cx + xOffset
      val headY = bottomEdgeY + p * maxTravel
      val tailY = (headY - dpF(7.5f)).coerceAtLeast(bottomEdgeY - dpF(2f))
      val dropAlpha = (alphaFactor * 215f).toInt().coerceIn(0, 255)

      dropletPaint.shader = LinearGradient(
        dropX,
        tailY,
        dropX,
        headY,
        intArrayOf(
          Color.TRANSPARENT,
          Color.argb((dropAlpha * 0.7f).toInt(), Color.red(colorPair.first), Color.green(colorPair.first), Color.blue(colorPair.first)),
          Color.argb(dropAlpha, Color.red(colorPair.second), Color.green(colorPair.second), Color.blue(colorPair.second)),
        ),
        floatArrayOf(0f, 0.55f, 1f),
        Shader.TileMode.CLAMP,
      )
      dropletPaint.strokeWidth = dpF(2.4f)
      canvas.drawLine(dropX, tailY, dropX, headY, dropletPaint)

      dropletTipPaint.color = colorPair.second
      dropletTipPaint.alpha = dropAlpha
      canvas.drawCircle(dropX, headY, dpF(1.65f), dropletTipPaint)
    }

    // Occasional delicate falling spark across the upper rim ("মাঝেমধ্যে এক দুইটা উপরে ফোটা")
    val topT = (rainPhase + 0.27f) % 1f
    if (topT in 0.10f..0.46f) {
      val tp = (topT - 0.10f) / 0.36f
      val tAlpha = ((1f - kotlin.math.abs(tp - 0.5f) * 2f) * 220f).toInt().coerceIn(0, 255)
      val arcAngleDeg = -125f + tp * 70f
      val rad = Math.toRadians(arcAngleDeg.toDouble())
      val px = cx + (ringOuterRadiusPx + dpF(2f)) * cos(rad).toFloat()
      val py = cy + (ringOuterRadiusPx + dpF(2f)) * sin(rad).toFloat() - dpF(2f) * (1f - tp)
      dropletTipPaint.color = Color.parseColor("#FFE599")
      dropletTipPaint.alpha = tAlpha
      canvas.drawCircle(px, py, dpF(1.75f), dropletTipPaint)
    }
  }
}
