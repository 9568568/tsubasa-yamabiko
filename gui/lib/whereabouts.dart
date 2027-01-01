// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Where an exit is entered, where its machine stands, and where it comes out.

import 'dart:math';

import 'package:material_ui/material_ui.dart';

import 'countries.dart';
import 'journeys.dart';
import 'l10n.dart';
import 'theme.dart';

/// Whereabouts are an exit's, as the core has found them out.
class Whereabouts {
  final String entered; // the country's code; '' where it is not known
  final String out;
  final String city; // the airport near there
  final int behindMs; // how much farther than the machine sites are
  const Whereabouts(this.entered, this.out,
      {this.city = '', this.behindMs = 0});

  static Whereabouts? fromJson(Object? j) => j is! Map
      ? null
      : Whereabouts((j['in'] as String?) ?? '', (j['out'] as String?) ?? '',
          city: (j['city'] as String?) ?? '',
          behindMs: (j['behind_ms'] as num?)?.toInt() ?? 0);

  /// Less than this nobody can tell: the machine stands where it comes out.
  static const felt = 10;
  int get behind => behindMs > felt ? behindMs : 0;

  String get outName => countryName(out.toLowerCase());
}

/// The way of what goes by an exit: from here, in at one place and out at
/// another, with the machine as the square on it, as far along as it stands.
class WayThrough extends StatelessWidget {
  final Whereabouts where;
  final int rttMs; // to the machine
  const WayThrough(this.where, this.rttMs, {super.key});

  @override
  Widget build(BuildContext context) => LayoutBuilder(builder: (context, box) {
        final end = box.maxWidth - 8, all = max(1, rttMs + where.behind);
        final machine =
            where.behind == 0 ? end : 8 + (end - 8) * max(0.3, rttMs / all);
        final out =
            [where.outName, if (where.city.isNotEmpty) where.city].join(' ');
        // It is handed on to a machine that stands in another country: how far
        // along that is nobody knows.
        final handed = where.behind == 0 &&
            where.entered.isNotEmpty &&
            where.entered != where.out;
        final stops = [
          (8.0, '', tr('This machine')),
          if (handed) (8 + (end - 8) * 0.4, tr('In at'), _name(where.entered)),
          if (where.behind > 0) (machine, tr('In at'), _name(where.entered)),
          (end, handed || where.behind > 0 ? tr('Out at') : '', out),
        ];
        Widget far(int ms, double from, double to) => Positioned(
            left: from,
            width: max(0, to - from),
            top: 0,
            child: Text.rich(
                TextSpan(text: '$ms', children: [
                  TextSpan(
                      text: ' ms',
                      style: TextStyle(
                          fontSize: 10,
                          fontWeight: FontWeight.w400,
                          color: context.inkSoft)),
                ]),
                textAlign: TextAlign.center,
                style: TextStyle(
                    fontSize: 13,
                    height: 1.1,
                    fontWeight: FontWeight.w700,
                    fontFeatures: const [FontFeature.tabularFigures()],
                    color: context.ink)));
        return SizedBox(
          height: 34 + context.letters(30),
          child: Stack(clipBehavior: Clip.none, children: [
            Positioned.fill(
                child: CustomPaint(
                    painter: _WayPainter([for (final s in stops) s.$1], machine,
                        context.lineColor, context.board))),
            far(rttMs, 8, machine),
            if (where.behind > 0) far(where.behind, machine, end),
            for (final (at, caption, place) in stops)
              Positioned.fill(
                top: 33,
                child: CustomSingleChildLayout(
                    delegate: Under(at),
                    child: Text.rich(
                        TextSpan(children: [
                          TextSpan(text: place),
                          if (caption.isNotEmpty)
                            TextSpan(
                                text: '\n$caption',
                                style: TextStyle(
                                    fontSize: 10,
                                    height: 1.4,
                                    fontWeight: FontWeight.w400,
                                    color: context.inkSoft)),
                        ]),
                        textAlign: TextAlign.center,
                        style: TextStyle(
                            fontSize: 13,
                            height: 1.2,
                            fontWeight:
                                at == 8 ? FontWeight.w500 : FontWeight.w700,
                            color: at == 8 ? context.inkSoft : context.ink))),
              ),
          ]),
        );
      });

  static String _name(String code) =>
      code.isEmpty ? '' : countryName(code.toLowerCase());
}

class _WayPainter extends CustomPainter {
  final List<double> stops;
  final double machine;
  final Color line, board;
  _WayPainter(this.stops, this.machine, this.line, this.board);

  @override
  void paint(Canvas canvas, Size size) {
    const y = 22.0;
    canvas.drawLine(
        Offset(stops.first, y),
        Offset(stops.last, y),
        Paint()
          ..color = line
          ..strokeWidth = 5
          ..strokeCap = StrokeCap.round);
    for (final x in stops) {
      if (x == machine) {
        square(double side, Color c) => canvas.drawRect(
            Rect.fromCenter(center: Offset(x, y), width: side, height: side),
            Paint()..color = c);
        square(17, line);
        square(8, board);
      } else {
        canvas.drawCircle(Offset(x, y), 6, Paint()..color = line);
        canvas.drawCircle(Offset(x, y), 3.2, Paint()..color = board);
      }
    }
  }

  @override
  bool shouldRepaint(_WayPainter old) =>
      old.stops.toString() != stops.toString() ||
      old.machine != machine ||
      old.line != line ||
      old.board != board;
}
