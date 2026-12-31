// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Which applications go into the tunnel, on Android: its system gives the VPN
// those that are chosen, or all but them (gui/android, Apps.kt). It holds with
// the tunnel on or off, and is no part of the configuration.

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'choosing.dart';
import 'editing.dart';
import 'l10n.dart';
import 'rail.dart';
import 'theme.dart';

class AppsPage extends StatefulWidget {
  const AppsPage({super.key});

  static void open(BuildContext context) => Navigator.of(context)
      .push(MaterialPageRoute<void>(builder: (_) => const AppsPage()));

  @override
  State<AppsPage> createState() => _AppsPageState();
}

class _AppsPageState extends State<AppsPage> {
  static const _app = MethodChannel('yamabiko');
  final _icons = <String, Future<Uint8List?>>{};
  late final _left = AppLifecycleListener(onHide: _take);
  String _how = 'all', _typed = '';
  final _which = <String>{};
  bool _another = false; // than what the system has been told
  List<(String, String)>? _there; // by what the system calls it, and a person

  @override
  void initState() {
    super.initState();
    _left;
    _read();
  }

  @override
  void dispose() {
    _take();
    _left.dispose();
    super.dispose();
  }

  Future<void> _read() async {
    final had = (await _app.invokeMapMethod<String, Object?>('apps'))!;
    if (!mounted) return;
    setState(() {
      _how = had['how'] as String;
      _which.addAll((had['which'] as List).cast());
      final all = [
        for (final a in had['there'] as List)
          ((a as List)[0] as String, a[1] as String)
      ];
      // Those that are chosen are at the top as the page opens, and stay where
      // they are when one is let go.
      _there = [
        ...all.where((a) => _which.contains(a.$1)),
        ...all.where((a) => !_which.contains(a.$1)),
      ];
    });
  }

  void _choose(VoidCallback change) {
    _another = true;
    setState(change);
  }

  /// Tells the system, as the person leaves: with every change it cuts the
  /// connections of all that is in the tunnel.
  void _take() {
    if (!_another) return;
    _another = false;
    _app.invokeMethod<void>('choose', {'how': _how, 'which': _which.toList()});
  }

  Widget _row((String, String) app) {
    final (id, name) = app;
    final chosen = _which.contains(id);
    return InkWell(
      onTap: () => _choose(() => chosen ? _which.remove(id) : _which.add(id)),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 9, 6, 9),
        child: Row(children: [
          SizedBox.square(
            dimension: 32,
            child: FutureBuilder(
                future: _icons[id] ??= _app.invokeMethod<Uint8List>('icon', id),
                builder: (_, icon) => icon.data == null
                    ? const SizedBox()
                    : Image.memory(icon.data!, gaplessPlayback: true)),
          ),
          const SizedBox(width: 14),
          Expanded(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 14, color: context.ink)),
              Text(id,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11, color: context.inkSoft)),
            ]),
          ),
          IgnorePointer(child: Checkbox(value: chosen, onChanged: (_) {})),
        ]),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final seen = [
      for (final a in _there ?? const <(String, String)>[])
        if ('${a.$1} ${a.$2}'.toLowerCase().contains(_typed)) a
    ];
    return Scaffold(
      body: SafeArea(
        bottom: false,
        child: Padding(
          padding: EdgeInsets.symmetric(horizontal: context.side),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SizedBox(height: 8),
            IconButton(
                icon: const Icon(Icons.arrow_back),
                tooltip: MaterialLocalizations.of(context).backButtonTooltip,
                onPressed: () => Navigator.of(context).pop()),
            BarHeading(tr('Applications in the tunnel'),
                trailing: Text(
                    _how == 'all' || _which.isEmpty
                        ? tr('All')
                        : tr('{n} ticked', {'n': '${_which.length}'}),
                    style: TextStyle(fontSize: 12, color: context.inkSoft))),
            Choice({
              'all': tr('All'),
              'only': tr('Only ticked'),
              'but': tr('All but ticked')
            }, _how,
                key: const ValueKey('apps-how'),
                onChanged: (how) => _choose(() => _how = how)),
            if (_how != 'all') ...[
              const SizedBox(height: 14),
              Field(
                  key: const ValueKey('apps-find'),
                  onChanged: (s) =>
                      setState(() => _typed = s.trim().toLowerCase()),
                  style: const TextStyle(fontSize: 13),
                  decoration: InputDecoration(
                      isDense: true,
                      prefixIcon: const Icon(Icons.search, size: 16),
                      hintText: tr('Find'))),
              const SizedBox(height: 14),
              Expanded(
                child: Container(
                  decoration: BoxDecoration(
                      color: context.board,
                      borderRadius:
                          const BorderRadius.vertical(top: Radius.circular(12)),
                      border: Border.all(color: context.rule)),
                  clipBehavior: Clip.antiAlias,
                  child: ListView.separated(
                      padding: EdgeInsets.only(
                          bottom: MediaQuery.paddingOf(context).bottom),
                      itemCount: seen.length,
                      separatorBuilder: (_, __) => const Divider(height: 1),
                      itemBuilder: (_, i) => _row(seen[i])),
                ),
              ),
            ],
          ]),
        ),
      ),
    );
  }
}
