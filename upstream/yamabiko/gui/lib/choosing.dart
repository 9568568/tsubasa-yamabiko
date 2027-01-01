// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// How one of several is chosen. A railway's ticket machine has no lists that
// drop down: what there is to choose from stands on keys, all of it in sight. So
// a few words are keys here, side by side, and one press does it. What is too
// much for that is a menu under its field, and the countries, of which there are
// over two hundred, have a board of their own (countries.dart).

import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import 'phone.dart';
import 'theme.dart';

/// One of [options], on keys where these fit in [width], and else in a menu.
class Choice<T> extends StatelessWidget {
  final Map<T, String> options;
  final T value;
  final ValueChanged<T>? onChanged;
  final double width;
  const Choice(this.options, this.value,
      {super.key, required this.onChanged, this.width = 360});

  @override
  Widget build(BuildContext context) {
    // What it is now is offered whatever it is, so that it can be shown.
    final all = {...options, if (!options.containsKey(value)) value: '$value'};
    final room = MediaQuery.sizeOf(context).width - 88; // in a dialog too
    return all.length <= 4 &&
            KeyRow.widths(context, all.values).reduce((a, b) => a + b + 2) <=
                (width < room ? width : room)
        ? KeyRow(all, value, onChanged: onChanged)
        : SizedBox(
            width: 280, child: MenuField(all, value, onChanged: onChanged));
  }
}

/// Keys side by side, one-hot: the one that is down is in the line's colour, as
/// "in use" is on the timetable. Of [KeyRow.several] any number may be down, and
/// what is pressed is told whether it is or not.
class KeyRow<T> extends StatelessWidget {
  final Map<T, String> options;
  final Set<T> down;
  final bool several;
  final ValueChanged<T>? onChanged;
  final double height;
  KeyRow(this.options, T value,
      {super.key, required this.onChanged, double? height})
      : down = {value},
        several = false,
        height = height ?? (onPhone ? 44 : 36);
  KeyRow.several(this.options, this.down,
      {super.key, required this.onChanged, double? height})
      : several = true,
        height = height ?? (onPhone ? 44 : 36);

  static const _words =
      TextStyle(fontSize: 13, height: 1.2, fontWeight: FontWeight.w600);

  /// How wide the key of each word is: as for the word when it is down, so that
  /// none moves as another is pressed.
  static List<double> widths(BuildContext context, Iterable<String> words) {
    final p = TextPainter(
        textDirection: Directionality.of(context),
        textScaler: MediaQuery.textScalerOf(context));
    final all = [
      for (final w in words)
        (p
                  ..text = TextSpan(
                      text: w,
                      style: DefaultTextStyle.of(context).style.merge(_words))
                  ..layout())
                .width
                .ceilToDouble() +
            28
    ];
    p.dispose();
    return all;
  }

  @override
  Widget build(BuildContext context) {
    final wide = widths(context, options.values), open = onChanged != null;
    final last = options.length - 1, on = Theme.of(context).colorScheme;
    return Wrap(spacing: 2, runSpacing: 2, children: [
      for (final (i, MapEntry(:key, value: word)) in options.entries.indexed)
        if (down.contains(key) case final down)
          Semantics(
            button: true,
            inMutuallyExclusiveGroup: !several,
            selected: down,
            child: Material(
              color: down
                  ? context.lineColor.withValues(alpha: open ? 1 : 0.5)
                  : Color.alphaBlend(
                      context.ink.withValues(alpha: 0.06), context.board),
              animationDuration: const Duration(milliseconds: 150),
              shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.horizontal(
                      left: Radius.circular(i == 0 ? 8 : 2),
                      right: Radius.circular(i == last ? 8 : 2))),
              clipBehavior: Clip.antiAlias,
              child: InkWell(
                onTap:
                    open && (several || !down) ? () => onChanged!(key) : null,
                child: SizedBox(
                  width: wide[i],
                  height: height,
                  child: Center(
                      child: Text(word,
                          maxLines: 1,
                          style: _words.copyWith(
                              fontWeight: down ? null : FontWeight.w400,
                              color: down
                                  ? on.onPrimary
                                  : open
                                      ? context.ink
                                      : context.inkFaint))),
                ),
              ),
            ),
          ),
    ]);
  }
}

/// What is chosen, in a field that opens what there is to choose from.
class Opens extends StatelessWidget {
  final Widget child;
  final String? label, help;
  final bool open, bare; // bare: within a table, which has lines of its own
  final EdgeInsetsGeometry? padding;
  final VoidCallback? onTap;
  const Opens(
      {super.key,
      required this.child,
      this.label,
      this.help,
      this.open = false,
      this.bare = false,
      this.padding,
      required this.onTap});

  @override
  Widget build(BuildContext context) {
    final arrow = Icon(open ? Icons.arrow_drop_up : Icons.arrow_drop_down,
        color: context.inkSoft);
    final said = DefaultTextStyle.merge(
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: Theme.of(context).textTheme.bodyLarge!.copyWith(
            fontSize: bare || padding != null ? 13 : 14,
            height: bare || padding != null ? 18 / 13 : 1.3,
            color: onTap == null ? context.inkFaint : context.ink),
        child: child);
    return Semantics(
      button: true,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(bare ? 4 : 10),
        child: bare
            ? Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(children: [Expanded(child: said), arrow]))
            : InputDecorator(
                isFocused: open,
                decoration: InputDecoration(
                    isDense: true,
                    enabled: onTap != null,
                    labelText: label,
                    helperText: help,
                    helperMaxLines: 3,
                    contentPadding: padding,
                    visualDensity:
                        padding == null ? null : VisualDensity.standard,
                    suffixIcon: arrow,
                    suffixIconConstraints:
                        const BoxConstraints(minWidth: 32, minHeight: 24)),
                child: said),
      ),
    );
  }
}

/// One of [options], in a menu under the field that has it.
class MenuField<T> extends StatelessWidget {
  final Map<T, String> options;
  final T value;
  final ValueChanged<T>? onChanged;
  final String? label, help;
  final bool bare, again;
  final EdgeInsetsGeometry? padding;
  const MenuField(this.options, this.value,
      {super.key,
      required this.onChanged,
      this.again = false,
      this.label,
      this.help,
      this.bare = false,
      this.padding});

  @override
  Widget build(BuildContext context) => MenuUnder(options, value,
      onChanged: onChanged,
      again: again,
      builder: (_, open, show) => Opens(
          label: label,
          help: help,
          open: open,
          bare: bare,
          padding: padding,
          onTap: show,
          child: Text(options[value] ?? '$value')));
}

/// A menu under what opens it: not narrower than that, of ten lines and scrolled
/// beyond, with what is chosen in sight.
class MenuUnder<T> extends StatefulWidget {
  final Map<T, String> options;
  final T? value;
  final ValueChanged<T>? onChanged;
  final bool again; // whether what is chosen may be chosen once more
  final String? about; // what it is for, over its lines
  final Widget Function(BuildContext context, bool open, VoidCallback? show)
      builder;
  const MenuUnder(this.options, this.value,
      {super.key,
      required this.onChanged,
      this.again = false,
      this.about,
      required this.builder});

  @override
  State<MenuUnder<T>> createState() => _MenuUnderState<T>();
}

class _MenuUnderState<T> extends State<MenuUnder<T>> {
  final _menu = MenuController();
  final _now = GlobalKey();
  bool _open = false;
  double _wide = 0;

  Widget? _about(BuildContext context, EdgeInsetsGeometry padding) =>
      switch (widget.about) {
        null => null,
        final about => Padding(
            padding: padding,
            child: Text(about,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 12, color: context.inkSoft))),
      };

  void _take(T key) {
    if (widget.again || key != widget.value) widget.onChanged?.call(key);
  }

  /// Where there is no room beside it, it is a sheet from below.
  Future<void> _sheet() async {
    final to = await showModalBottomSheet<(T,)>(
        context: context,
        showDragHandle: true,
        backgroundColor: context.board,
        builder: (c) => SafeArea(
              child: ListView(shrinkWrap: true, children: [
                if (_about(c, const EdgeInsets.fromLTRB(16, 0, 16, 8))
                    case final about?)
                  about,
                for (final MapEntry(:key, value: word)
                    in widget.options.entries)
                  ListTile(
                      title: Text(word),
                      selected: key == widget.value,
                      trailing:
                          key == widget.value ? const Icon(Icons.check) : null,
                      onTap: () => Navigator.pop(c, (key,))),
              ]),
            ));
    if (to != null && mounted) _take(to.$1);
  }

  void _show() {
    if (context.narrow) {
      _sheet();
    } else if (_menu.isOpen) {
      _menu.close();
    } else {
      setState(() => _wide = math.max(context.size!.width, 160));
      _menu.open();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_now.currentContext case final now?) {
          Scrollable.ensureVisible(now, alignment: 0.5);
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) => MenuAnchor(
        controller: _menu,
        consumeOutsideTap: true,
        crossAxisUnconstrained: false,
        alignmentOffset: const Offset(0, 4),
        style: MenuStyle(
            minimumSize: WidgetStatePropertyAll(Size(_wide, 0)),
            maximumSize: WidgetStatePropertyAll(
                Size(math.max(_wide, 420), 10 * MenuLine.height + 12))),
        onOpen: () => setState(() => _open = true),
        onClose: () => setState(() => _open = false),
        menuChildren: [
          if (_about(context, const EdgeInsets.fromLTRB(14, 4, 14, 6))
              case final about?)
            about,
          for (final MapEntry(:key, value: word) in widget.options.entries)
            MenuLine(word,
                key: key == widget.value ? _now : null,
                chosen: key == widget.value,
                onTap: () => _take(key)),
        ],
        child: widget.builder(
            context, _open, widget.onChanged == null ? null : _show),
      );
}

/// A line of a menu.
class MenuLine extends StatelessWidget {
  static const double height = 40;
  final String text;
  final bool chosen;
  final VoidCallback? onTap;
  const MenuLine(this.text,
      {super.key, this.chosen = false, required this.onTap});

  @override
  Widget build(BuildContext context) => MenuItemButton(
        autofocus: chosen,
        onPressed: onTap,
        style: ButtonStyle(
            backgroundColor: WidgetStatePropertyAll(
                chosen ? context.lineColor.withValues(alpha: 0.10) : null)),
        trailingIcon: chosen
            ? Icon(Icons.check, size: 18, color: context.lineColor)
            : null,
        child: Text(text,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style:
                chosen ? const TextStyle(fontWeight: FontWeight.w600) : null),
      );
}
