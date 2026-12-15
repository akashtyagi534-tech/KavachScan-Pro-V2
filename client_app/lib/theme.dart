import 'dart:math' as math;
import 'dart:ui' show ImageFilter;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

const String kDefaultApiBase =
    "https://kavachscan-pro-api-production.up.railway.app";


/// Programmatic In-App Vector Brand Logo for KavachScan Client (Obsidian + Emerald/Cyan Shield + Hacker-Eye Iris)
class KavachClientShieldLogo extends StatelessWidget {
  final double size;
  const KavachClientShieldLogo({super.key, this.size = 40});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        color: kObsidianBg,
        border: Border.all(color: kElectricEmerald.withOpacity(0.75), width: 1.4),
        boxShadow: [
          BoxShadow(
            color: kElectricEmerald.withOpacity(0.32),
            blurRadius: size * 0.35,
          ),
        ],
      ),
      child: CustomPaint(painter: _ClientShieldLogoPainter()),
    );
  }
}

class _ClientShieldLogoPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final cx = size.width / 2;
    final cy = size.height / 2;
    final w = size.width;
    final h = size.height;

    final shieldPath = Path()
      ..moveTo(cx, h * 0.14)
      ..lineTo(w * 0.82, h * 0.28)
      ..lineTo(w * 0.77, h * 0.62)
      ..quadraticBezierTo(cx, h * 0.86, cx, h * 0.88)
      ..quadraticBezierTo(cx, h * 0.86, w * 0.23, h * 0.62)
      ..lineTo(w * 0.18, h * 0.28)
      ..close();

    final fillPaint = Paint()
      ..shader = const LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [Color(0xFF0A2422), Color(0xFF081B2C)],
      ).createShader(Rect.fromLTWH(0, 0, w, h));
    canvas.drawPath(shieldPath, fillPaint);

    final borderPaint = Paint()
      ..shader = const LinearGradient(
        colors: [kElectricEmerald, kCyberCyan],
      ).createShader(Rect.fromLTWH(0, 0, w, h))
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(1.8, w * 0.055)
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(shieldPath, borderPaint);

    final irisOuter = Paint()
      ..color = kCyberCyan.withOpacity(0.85)
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(1.1, w * 0.032);
    canvas.drawCircle(Offset(cx, cy + h * 0.02), w * 0.16, irisOuter);

    final pupil = Paint()
      ..color = kElectricEmerald
      ..style = PaintingStyle.fill;
    canvas.drawCircle(Offset(cx, cy + h * 0.02), w * 0.065, pupil);
  }

  @override
  bool shouldRepaint(covariant _ClientShieldLogoPainter oldDelegate) => false;
}

// Luxury Dark Glassmorphism & Cyberpunk Fintech Color Palette
const Color kObsidianBg = Color(0xFF06090F);
const Color kMidnightNavy = Color(0xFF0B1220);
const Color kElectricEmerald = Color(0xFF00F5A0);
const Color kCyberCyan = Color(0xFF00D9F5);
const Color kAlertCrimson = Color(0xFFFF2A5F);
const Color kAlertOrange = Color(0xFFFF8A00);
const Color kGlassBorder = Color(0x4000F5D4);
const Color kGlassSurface = Color(0x1F0F1C2E);

void showKavachSnack(BuildContext context, String msg, {bool isError = false}) {
  ScaffoldMessenger.of(context).showSnackBar(
    SnackBar(
      backgroundColor: kMidnightNavy,
      content: Text(
        msg,
        style: TextStyle(color: isError ? kAlertCrimson : kElectricEmerald),
      ),
    ),
  );
}

class FrostedGlassCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final Color borderColor;
  final Color? bottomGlowColor;
  final VoidCallback? onTap;

  const FrostedGlassCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
    this.borderRadius = 22,
    this.borderColor = kGlassBorder,
    this.bottomGlowColor,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final card = ClipRRect(
      borderRadius: BorderRadius.circular(borderRadius),
      child: BackdropFilter(
        filter: ImageFilter.blur(sigmaX: 14, sigmaY: 14),
        child: Container(
          padding: padding,
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(borderRadius),
            gradient: const LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: [
                Color(0x33142438),
                Color(0x1A09111C),
              ],
            ),
            border: Border.all(color: borderColor, width: 1.1),
            boxShadow: [
              if (bottomGlowColor != null)
                BoxShadow(
                  color: bottomGlowColor!,
                  blurRadius: 18,
                  spreadRadius: -4,
                  offset: const Offset(0, 6),
                ),
            ],
          ),
          child: child,
        ),
      ),
    );

    if (onTap != null) {
      return GestureDetector(
        onTap: () {
          HapticFeedback.lightImpact();
          onTap!();
        },
        child: card,
      );
    }
    return card;
  }
}

class ThreeRingCyberGaugePainter extends CustomPainter {
  final int score;
  final double pulseValue;

  ThreeRingCyberGaugePainter({required this.score, required this.pulseValue});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final maxRadius = math.min(size.width, size.height) * 0.42;

    final Color primaryColor = score >= 80
        ? kElectricEmerald
        : (score >= 50 ? kAlertOrange : kAlertCrimson);
    final Color secondaryColor = score >= 80
        ? kCyberCyan
        : (score >= 50 ? const Color(0xFFFACC15) : kAlertOrange);

    final dotPaint = Paint()..style = PaintingStyle.fill;
    for (int row = -4; row <= 4; row++) {
      for (int col = 0; col < 5; col++) {
        final distFactor = (5 - col) / 5.0;
        dotPaint.color = primaryColor.withOpacity(0.12 * distFactor);
        final dy = center.dy + row * 11.0;
        final dxLeft = center.dx - maxRadius - 18 - col * 10.0;
        final dxRight = center.dx + maxRadius + 18 + col * 10.0;
        if (dxLeft > 4) canvas.drawCircle(Offset(dxLeft, dy), 1.7, dotPaint);
        if (dxRight < size.width - 4) {
          canvas.drawCircle(Offset(dxRight, dy), 1.7, dotPaint);
        }
      }
    }

    final glowPaint = Paint()
      ..color = primaryColor.withOpacity(0.13 + 0.05 * pulseValue)
      ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 26)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 18;
    canvas.drawCircle(center, maxRadius * 0.92, glowPaint);

    final track1 = Paint()
      ..color = const Color(0x2200D9F5)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 6;
    canvas.drawCircle(center, maxRadius, track1);

    final sweep1 = (score.clamp(0, 100) / 100.0) * 2 * math.pi * 0.85;
    final ring1Paint = Paint()
      ..shader = const SweepGradient(
        colors: [kCyberCyan, kElectricEmerald, kCyberCyan],
      ).createShader(Rect.fromCircle(center: center, radius: maxRadius))
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = 6.5;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: maxRadius),
      -math.pi * 0.75,
      sweep1,
      false,
      ring1Paint,
    );

    final r2 = maxRadius * 0.84;
    final track2 = Paint()
      ..color = const Color(0x1E00F5A0)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 4;
    canvas.drawCircle(center, r2, track2);

    final ring2Paint = Paint()
      ..color = secondaryColor.withOpacity(0.85)
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = 4.5;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: r2),
      -math.pi * 0.5,
      (score.clamp(0, 100) / 100.0) * 2 * math.pi * 0.78,
      false,
      ring2Paint,
    );

    final r3 = maxRadius * 0.69;
    final track3 = Paint()
      ..color = const Color(0x24FFFFFF)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.5;
    canvas.drawCircle(center, r3, track3);

    final ring3Paint = Paint()
      ..color = primaryColor
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = 3.2;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: r3),
      math.pi * 0.15,
      (score.clamp(0, 100) / 100.0) * 2 * math.pi * 0.68,
      false,
      ring3Paint,
    );
  }

  @override
  bool shouldRepaint(covariant ThreeRingCyberGaugePainter oldDelegate) =>
      oldDelegate.score != score || oldDelegate.pulseValue != pulseValue;
}

class AttackSurfaceLinesPainter extends CustomPainter {
  final bool hasDatabaseRisk;
  final bool hasGitHubLeak;
  final double animPhase;

  AttackSurfaceLinesPainter({
    required this.hasDatabaseRisk,
    required this.hasGitHubLeak,
    required this.animPhase,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width * 0.50, size.height * 0.50);
    final serverIpPos = Offset(size.width * 0.20, size.height * 0.25);
    final dataPos = Offset(size.width * 0.79, size.height * 0.24);
    final githubPos = Offset(size.width * 0.23, size.height * 0.76);
    final dbPos = Offset(size.width * 0.80, size.height * 0.74);

    _drawNeonLink(canvas, center, serverIpPos, kElectricEmerald);
    _drawNeonLink(canvas, center, dataPos, kCyberCyan);
    _drawNeonLink(
      canvas,
      center,
      githubPos,
      hasGitHubLeak ? kAlertOrange : kElectricEmerald,
    );
    _drawNeonLink(
      canvas,
      center,
      dbPos,
      hasDatabaseRisk ? kAlertCrimson : kElectricEmerald,
    );
  }

  void _drawNeonLink(Canvas canvas, Offset from, Offset to, Color color) {
    final glowPaint = Paint()
      ..color = color.withOpacity(0.28)
      ..strokeWidth = 4
      ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6);
    canvas.drawLine(from, to, glowPaint);

    final linePaint = Paint()
      ..color = color.withOpacity(0.75)
      ..strokeWidth = 1.6;
    canvas.drawLine(from, to, linePaint);

    final dir = (to - from);
    final length = dir.distance;
    if (length <= 0) return;
    final unit = dir / length;
    final normal = Offset(-unit.dy, unit.dx) * 6.0;

    final dotPaint = Paint()
      ..color = color
      ..style = PaintingStyle.fill;

    for (double t = 0.18; t <= 0.84; t += 0.14) {
      final p = from + dir * t + normal;
      canvas.drawCircle(p, 1.6, dotPaint);
    }

    final packetT = 0.22 + (animPhase * 0.56);
    final packetPos = from + dir * packetT - normal;
    canvas.drawCircle(packetPos, 2.8, dotPaint);
  }

  @override
  bool shouldRepaint(covariant AttackSurfaceLinesPainter oldDelegate) => true;
}

class VoiceWaveformPainter extends CustomPainter {
  final double phase;
  final bool active;

  VoiceWaveformPainter({required this.phase, required this.active});

  @override
  void paint(Canvas canvas, Size size) {
    const int barCount = 46;
    final double spacing = size.width / barCount;
    final double midY = size.height / 2;

    for (int i = 0; i < barCount; i++) {
      final double norm = (i - barCount / 2).abs() / (barCount / 2);
      final double envelope = math.max(0.08, 1.0 - norm * norm);
      final double wave = active
          ? (0.45 + 0.55 * math.sin(phase * 2 * math.pi + i * 0.45).abs())
          : (0.28 + 0.52 * math.sin(i * 0.55 + phase * math.pi).abs());
      final double barHeight =
          math.max(3.0, size.height * 0.88 * envelope * wave);

      final double ratio = i / barCount;
      Color barColor;
      if (ratio < 0.25) {
        barColor = kCyberCyan;
      } else if (ratio < 0.50) {
        barColor = const Color(0xFFA855F7); // Neon Purple
      } else if (ratio < 0.75) {
        barColor = kAlertCrimson;
      } else {
        barColor = kElectricEmerald;
      }

      final paint = Paint()
        ..color = barColor.withOpacity(0.92)
        ..strokeWidth = 2.4
        ..strokeCap = StrokeCap.round;

      final double x = i * spacing + spacing / 2;
      canvas.drawLine(
        Offset(x, midY - barHeight / 2),
        Offset(x, midY + barHeight / 2),
        paint,
      );
    }
  }

  @override
  bool shouldRepaint(covariant VoiceWaveformPainter oldDelegate) =>
      oldDelegate.phase != phase || oldDelegate.active != active;
}
