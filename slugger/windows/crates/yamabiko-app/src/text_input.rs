use gpui::{
    actions, div, fill, hsla, point, prelude::*, px, relative, rgb, rgba, size, App, Bounds,
    ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, FocusHandle, Focusable, GlobalElementId, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window,
};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

actions!(
    yamabiko_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        Up,
        Down,
        Enter,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        Paste,
        Cut,
        Copy,
    ]
);

pub fn bind_text_input_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some("YamabikoInput")),
        KeyBinding::new("delete", Delete, Some("YamabikoInput")),
        KeyBinding::new("left", Left, Some("YamabikoInput")),
        KeyBinding::new("right", Right, Some("YamabikoInput")),
        KeyBinding::new("up", Up, Some("YamabikoInput")),
        KeyBinding::new("down", Down, Some("YamabikoInput")),
        KeyBinding::new("enter", Enter, Some("YamabikoInput")),
        KeyBinding::new("shift-left", SelectLeft, Some("YamabikoInput")),
        KeyBinding::new("shift-right", SelectRight, Some("YamabikoInput")),
        KeyBinding::new("home", Home, Some("YamabikoInput")),
        KeyBinding::new("end", End, Some("YamabikoInput")),
        KeyBinding::new("ctrl-a", SelectAll, Some("YamabikoInput")),
        KeyBinding::new("cmd-a", SelectAll, Some("YamabikoInput")),
        KeyBinding::new("ctrl-v", Paste, Some("YamabikoInput")),
        KeyBinding::new("cmd-v", Paste, Some("YamabikoInput")),
        KeyBinding::new("ctrl-c", Copy, Some("YamabikoInput")),
        KeyBinding::new("cmd-c", Copy, Some("YamabikoInput")),
        KeyBinding::new("ctrl-x", Cut, Some("YamabikoInput")),
        KeyBinding::new("cmd-x", Cut, Some("YamabikoInput")),
    ]);
}

pub struct TextField {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    masked: bool,
    multiline: bool,
    dark: bool,
    accent_hex: u32,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_lines: Vec<(Range<usize>, ShapedLine)>,
    last_line_height: Pixels,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
}

impl TextField {
    pub fn new(placeholder: impl Into<SharedString>, masked: bool, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: SharedString::default(),
            placeholder: placeholder.into(),
            masked,
            multiline: false,
            dark: true,
            accent_hex: 0x30D158,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_lines: Vec::new(),
            last_line_height: px(20.0),
            last_bounds: None,
            is_selecting: false,
        }
    }

    pub fn new_multiline(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        let mut f = Self::new(placeholder, false, cx);
        f.multiline = true;
        f
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn set_text(&mut self, value: impl Into<SharedString>, cx: &mut Context<Self>) {
        let s: SharedString = value.into();
        let len = s.len();
        self.content = s;
        self.selected_range = len..len;
        self.selection_reversed = false;
        self.marked_range = None;
        cx.notify();
    }

    pub fn set_theme(&mut self, dark: bool, accent_hex: u32) {
        self.dark = dark;
        self.accent_hex = accent_hex;
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn up(&mut self, _: &Up, window: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            return;
        }
        let target = self.vertical_move_offset(self.cursor_offset(), -1);
        self.move_to(target, window, cx);
    }

    fn down(&mut self, _: &Down, window: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            return;
        }
        let target = self.vertical_move_offset(self.cursor_offset(), 1);
        self.move_to(target, window, cx);
    }

    fn enter(&mut self, _: &Enter, window: &mut Window, cx: &mut Context<Self>) {
        if self.multiline {
            self.replace_text_in_range(None, "\n", window, cx);
        }
    }

    fn line_ranges(&self) -> Vec<Range<usize>> {
        let s = self.content.as_ref();
        let mut ranges = Vec::new();
        let mut start = 0usize;
        for (idx, ch) in s.char_indices() {
            if ch == '\n' {
                ranges.push(start..idx);
                start = idx + 1;
            }
        }
        ranges.push(start..s.len());
        ranges
    }

    fn vertical_move_offset(&self, cursor: usize, delta: isize) -> usize {
        let ranges = self.line_ranges();
        let cur_row = ranges
            .iter()
            .position(|r| cursor >= r.start && cursor <= r.end)
            .unwrap_or(ranges.len().saturating_sub(1));
        let col_chars = self.content[ranges[cur_row].start..cursor.min(ranges[cur_row].end)]
            .chars()
            .count();
        let target_row = (cur_row as isize + delta).clamp(0, (ranges.len() - 1) as isize) as usize;
        let tr = &ranges[target_row];
        let line_str = &self.content[tr.clone()];
        let byte_col = line_str
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(line_str.len());
        tr.start + byte_col
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        if self.multiline {
            let cursor = self.cursor_offset();
            let line_start = self.content[..cursor]
                .rfind('\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            self.move_to(line_start, window, cx);
        } else {
            self.move_to(0, window, cx);
        }
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        if self.multiline {
            let cursor = self.cursor_offset();
            let line_end = self.content[cursor..]
                .find('\n')
                .map(|i| cursor + i)
                .unwrap_or(self.content.len());
            self.move_to(line_end, window, cx);
        } else {
            self.move_to(self.content.len(), window, cx);
        }
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                return;
            }
            self.select_to(prev, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                return;
            }
            self.select_to(next, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let clean = if self.multiline {
                text.replace("\r\n", "\n").replace('\r', "\n")
            } else {
                text.replace(['\r', '\n'], "")
            };
            self.replace_text_in_range(None, &clean, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() && !self.masked {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            if !self.masked {
                cx.write_to_clipboard(ClipboardItem::new_string(
                    self.content[self.selected_range.clone()].to_string(),
                ));
            }
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.is_selecting = true;
        window.focus(&self.focus_handle, cx);
        let idx = self.index_for_mouse(ev.position);
        if ev.modifiers.shift {
            self.select_to(idx, window, cx);
        } else {
            self.move_to(idx, window, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse(ev.position), window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let clamped = offset.min(self.content.len());
        self.selected_range = clamped..clamped;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let clamped = offset.min(self.content.len());
        if self.selection_reversed {
            self.selected_range.start = clamped;
        } else {
            self.selected_range.end = clamped;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse(&self, pos: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        if self.multiline {
            let Some(bounds) = self.last_bounds.as_ref() else {
                return self.content.len();
            };
            if self.last_lines.is_empty() {
                return self.content.len();
            }
            if pos.y < bounds.top() {
                return 0;
            }
            let lh = self.last_line_height.max(px(1.0));
            let row = ((pos.y - bounds.top()) / lh).floor().max(0.0) as usize;
            let row = row.min(self.last_lines.len() - 1);
            let (range, line) = &self.last_lines[row];
            let local_idx = line.closest_index_for_x(pos.x - bounds.left());
            return (range.start + local_idx).min(range.end);
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref()) else {
            return self.content.len();
        };
        if pos.y < bounds.top() {
            return 0;
        }
        if pos.y > bounds.bottom() {
            return self.content.len();
        }
        let idx = line.closest_index_for_x(pos.x - bounds.left());
        if self.masked {
            // Map bullet display index back to char boundary
            let chars = idx / '•'.len_utf8();
            self.content
                .char_indices()
                .nth(chars)
                .map(|(i, _)| i)
                .unwrap_or(self.content.len())
        } else {
            idx.min(self.content.len())
        }
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8 = 0;
        let mut utf16 = 0;
        for ch in self.content.chars() {
            if utf16 >= offset {
                break;
            }
            utf16 += ch.len_utf16();
            utf8 += ch.len_utf8();
        }
        utf8
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16 = 0;
        let mut utf8 = 0;
        for ch in self.content.chars() {
            if utf8 >= offset {
                break;
            }
            utf8 += ch.len_utf8();
            utf16 += ch.len_utf16();
        }
        utf16
    }

    fn range_to_utf16(&self, r: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(r.start)..self.offset_to_utf16(r.end)
    }

    fn range_from_utf16(&self, r: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(r.start)..self.offset_from_utf16(r.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let r = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&r));
        Some(self.content[r].to_string())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(&mut self, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked_range.as_ref().map(|r| self.range_to_utf16(r))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let r = range_utf16
            .as_ref()
            .map(|r16| self.range_from_utf16(r16))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = r.start.min(self.content.len());
        let end = r.end.min(self.content.len());
        self.content =
            format!("{}{}{}", &self.content[..start], new_text, &self.content[end..]).into();
        let pos = start + new_text.len();
        self.selected_range = pos..pos;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let r = range_utf16
            .as_ref()
            .map(|r16| self.range_from_utf16(r16))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = r.start.min(self.content.len());
        let end = r.end.min(self.content.len());
        self.content =
            format!("{}{}{}", &self.content[..start], new_text, &self.content[end..]).into();
        self.marked_range = if !new_text.is_empty() {
            Some(start..start + new_text.len())
        } else {
            None
        };
        let ins_u16 = self.offset_to_utf16(start);
        let new_u16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_utf16
            .map(|sel| {
                self.range_from_utf16(
                    &(ins_u16 + sel.start.min(new_u16)..ins_u16 + sel.end.min(new_u16)),
                )
            })
            .unwrap_or(start + new_text.len()..start + new_text.len());
        self.selection_reversed = false;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let r = self.range_from_utf16(&range_utf16);
        if self.multiline {
            let lh = self.last_line_height.max(px(1.0));
            for (row, (lr, line)) in self.last_lines.iter().enumerate() {
                if r.start >= lr.start && r.start <= lr.end {
                    let y = bounds.top() + lh * (row as f32);
                    let x0 = line.x_for_index(r.start - lr.start);
                    let x1 = line.x_for_index(r.end.min(lr.end).saturating_sub(lr.start));
                    return Some(Bounds::from_corners(
                        point(bounds.left() + x0, y),
                        point(bounds.left() + x1, y + lh),
                    ));
                }
            }
            return None;
        }
        let layout = self.last_layout.as_ref()?;
        Some(Bounds::from_corners(
            point(bounds.left() + layout.x_for_index(r.start), bounds.top()),
            point(bounds.left() + layout.x_for_index(r.end), bounds.bottom()),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        pt: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        if self.multiline {
            let utf8 = self.index_for_mouse(pt).min(self.content.len());
            return Some(self.offset_to_utf16(utf8));
        }
        let lp = self.last_bounds?.localize(&pt)?;
        let layout = self.last_layout.as_ref()?;
        let utf8 = layout.closest_index_for_x(lp.x).min(self.content.len());
        Some(self.offset_to_utf16(utf8))
    }
}

struct FieldElement {
    input: Entity<TextField>,
}

struct FieldPrepaint {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for FieldElement {
    type RequestLayoutState = ();
    type PrepaintState = FieldPrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) -> FieldPrepaint {
        let input = self.input.read(cx);
        let style = window.text_style();
        let placeholder_col = if input.dark {
            hsla(0.0, 0.0, 1.0, 0.35)
        } else {
            hsla(0.0, 0.0, 0.0, 0.35)
        };
        let (display, color, display_cursor, display_sel): (SharedString, _, usize, Range<usize>) =
            if input.content.is_empty() {
                (input.placeholder.clone(), placeholder_col, 0, 0..0)
            } else if input.masked {
                let bullet_len = '•'.len_utf8();
                let chars = input.content.chars().count();
                let disp: SharedString = "•".repeat(chars).into();
                let map_idx = |utf8_i: usize| -> usize {
                    input.content[..utf8_i.min(input.content.len())].chars().count() * bullet_len
                };
                let c = map_idx(input.cursor_offset());
                let s = map_idx(input.selected_range.start)..map_idx(input.selected_range.end);
                (disp, style.color, c, s)
            } else {
                (
                    input.content.clone(),
                    style.color,
                    input.cursor_offset(),
                    input.selected_range.clone(),
                )
            };

        let base_run = TextRun {
            len: display.len(),
            font: style.font(),
            color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if !input.masked {
            if let Some(ref mr) = input.marked_range {
                vec![
                    TextRun {
                        len: mr.start.min(display.len()),
                        ..base_run.clone()
                    },
                    TextRun {
                        len: mr.end.min(display.len()).saturating_sub(mr.start.min(display.len())),
                        underline: Some(UnderlineStyle {
                            color: Some(base_run.color),
                            thickness: px(1.0),
                            wavy: false,
                        }),
                        ..base_run.clone()
                    },
                    TextRun {
                        len: display.len().saturating_sub(mr.end.min(display.len())),
                        ..base_run
                    },
                ]
                .into_iter()
                .filter(|r| r.len > 0)
                .collect()
            } else {
                vec![base_run]
            }
        } else {
            vec![base_run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display, font_size, &runs, None);
        let accent = rgb(input.accent_hex);

        let (selection, cursor) = if display_sel.is_empty() {
            let cx_pos = line.x_for_index(display_cursor);
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cx_pos, bounds.top() + px(1.0)),
                        size(px(1.8), (bounds.bottom() - bounds.top()) - px(2.0)),
                    ),
                    accent,
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(bounds.left() + line.x_for_index(display_sel.start), bounds.top()),
                        point(bounds.left() + line.x_for_index(display_sel.end), bounds.bottom()),
                    ),
                    rgba((input.accent_hex << 8) | 0x44),
                )),
                None,
            )
        };

        FieldPrepaint {
            line: Some(line),
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        prepaint: &mut FieldPrepaint,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(sel) = prepaint.selection.take() {
            window.paint_quad(sel);
        }
        let line = prepaint.line.take().unwrap();
        let _ = line.paint(
            bounds.origin,
            window.line_height(),
            gpui::TextAlign::Left,
            None,
            window,
            cx,
        );
        if focus.is_focused(window) {
            if let Some(cur) = prepaint.cursor.take() {
                window.paint_quad(cur);
            }
        }
        self.input.update(cx, |inp, _| {
            inp.last_layout = Some(line);
            inp.last_bounds = Some(bounds);
        });
    }
}

struct MultiLineElement {
    input: Entity<TextField>,
}

struct MultiLinePrepaint {
    lines: Vec<(Range<usize>, ShapedLine)>,
    line_height: Pixels,
    cursor: Option<PaintQuad>,
    selections: Vec<PaintQuad>,
}

impl Element for MultiLineElement {
    type RequestLayoutState = ();
    type PrepaintState = MultiLinePrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let rows = self.input.read(cx).line_ranges().len().max(6);
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = (window.line_height() * (rows as f32)).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) -> MultiLinePrepaint {
        let input = self.input.read(cx);
        let style = window.text_style();
        let line_height = window.line_height();
        let font_size = style.font_size.to_pixels(window.rem_size());
        let accent = rgb(input.accent_hex);
        let placeholder_col = if input.dark {
            hsla(0.0, 0.0, 1.0, 0.35)
        } else {
            hsla(0.0, 0.0, 0.0, 0.35)
        };

        if input.content.is_empty() {
            let mut lines = Vec::new();
            for part in input.placeholder.split('\n') {
                let disp: SharedString = part.to_string().into();
                let run = TextRun {
                    len: disp.len(),
                    font: style.font(),
                    color: placeholder_col,
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let shaped = window
                    .text_system()
                    .shape_line(disp, font_size, &[run], None);
                lines.push((0..0, shaped));
            }
            let cursor = Some(fill(
                Bounds::new(
                    point(bounds.left(), bounds.top() + px(1.0)),
                    size(px(1.8), line_height - px(2.0)),
                ),
                accent,
            ));
            return MultiLinePrepaint {
                lines,
                line_height,
                cursor,
                selections: Vec::new(),
            };
        }

        let ranges = input.line_ranges();
        let cursor_off = input.cursor_offset();
        let sel = input.selected_range.clone();
        let mut lines = Vec::with_capacity(ranges.len());
        let mut selections = Vec::new();
        let mut cursor = None;

        for (row, r) in ranges.into_iter().enumerate() {
            let y = bounds.top() + line_height * (row as f32);
            let slice = &input.content[r.clone()];
            let disp: SharedString = slice.to_string().into();
            let run = TextRun {
                len: disp.len(),
                font: style.font(),
                color: style.color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            let shaped = window
                .text_system()
                .shape_line(disp, font_size, &[run], None);

            if !sel.is_empty() && sel.start <= r.end && sel.end >= r.start {
                let s0 = sel.start.max(r.start) - r.start;
                let s1 = sel.end.min(r.end) - r.start;
                let x0 = shaped.x_for_index(s0);
                let mut x1 = shaped.x_for_index(s1);
                if sel.end > r.end {
                    x1 += px(6.0);
                }
                if x1 > x0 {
                    selections.push(fill(
                        Bounds::from_corners(
                            point(bounds.left() + x0, y),
                            point(bounds.left() + x1, y + line_height),
                        ),
                        rgba((input.accent_hex << 8) | 0x44),
                    ));
                }
            } else if sel.is_empty() && cursor.is_none() && cursor_off >= r.start && cursor_off <= r.end {
                let cx_pos = shaped.x_for_index(cursor_off - r.start);
                cursor = Some(fill(
                    Bounds::new(
                        point(bounds.left() + cx_pos, y + px(1.0)),
                        size(px(1.8), line_height - px(2.0)),
                    ),
                    accent,
                ));
            }
            lines.push((r, shaped));
        }

        MultiLinePrepaint {
            lines,
            line_height,
            cursor,
            selections,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        prepaint: &mut MultiLinePrepaint,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        for sel in prepaint.selections.drain(..) {
            window.paint_quad(sel);
        }
        let lh = prepaint.line_height;
        for (row, (_, line)) in prepaint.lines.iter().enumerate() {
            let _ = line.paint(
                point(bounds.left(), bounds.top() + lh * (row as f32)),
                lh,
                gpui::TextAlign::Left,
                None,
                window,
                cx,
            );
        }
        if focus.is_focused(window) {
            if let Some(cur) = prepaint.cursor.take() {
                window.paint_quad(cur);
            }
        }
        let saved_lines = std::mem::take(&mut prepaint.lines);
        self.input.update(cx, |inp, _| {
            inp.last_lines = saved_lines;
            inp.last_line_height = lh;
            inp.last_bounds = Some(bounds);
        });
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle.is_focused(window);
        let bg = if self.dark { rgb(0x161619) } else { rgb(0xFFFFFF) };
        let border = if focused {
            rgb(self.accent_hex)
        } else if self.dark {
            rgb(0x323238)
        } else {
            rgb(0xD5D7DE)
        };
        let text_col = if self.dark { rgb(0xF5F5F7) } else { rgb(0x1D1D1F) };

        let base = div()
            .id(SharedString::from(format!(
                "yamabiko-input-{}",
                cx.entity_id().as_u64()
            )))
            .key_context("YamabikoInput")
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::enter))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::cut))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            .rounded(px(8.0))
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_color(text_col);

        if self.multiline {
            base.min_h(px(136.0))
                .max_h(px(220.0))
                .p(px(10.0))
                .overflow_y_scroll()
                .text_size(px(12.0))
                .line_height(px(19.0))
                .child(MultiLineElement {
                    input: cx.entity(),
                })
        } else {
            base.h(px(34.0))
                .px(px(10.0))
                .flex()
                .items_center()
                .overflow_hidden()
                .text_size(px(13.0))
                .child(FieldElement {
                    input: cx.entity(),
                })
        }
    }
}
