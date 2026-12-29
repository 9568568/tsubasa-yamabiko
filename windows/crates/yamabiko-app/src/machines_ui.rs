// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Native `gpui` `Machines` view (`M7`) for Windows Yamabiko:
//! - Create new Mesh network (with mandatory one-time `tsubasa-owner:` backup card)
//!   OR join via `tsubasa-join:` / `tsubasa-share:` paste
//! - Peer board (`NAME.internal`, `10.x.y.z`, online/direct/relayed status & RTT,
//!   exit picker: `Direct`, `NAME.internal`, `BY>NAME.internal`)
//! - Invite / Share drawer with copyable token + pure-Rust `QrMatrix` rendered natively in `gpui`
//! - Remote node inspector panel (`/at/NAME/...`: Things, Flows, Logs, Settings,
//!   trigger 60s trial remote update, restart, revoke share / remove machine).

use crate::backend::{GeneratedTicket, RemoteInspectState, RemovePreviewState};
use crate::ui::{Palette, YamabikoRoot};
use gpui::{
    div, prelude::*, px, rgb, rgba, ClipboardItem, Context, CursorStyle, FontWeight, SharedString,
};
use tsubasa_core::mesh::{extract_join_or_share, MeshPeerView, QrMatrix};

fn mesh_lost_label(lost: &str) -> &'static str {
    match lost {
        "network" => "网络或 UDP 受阻",
        "routers" => "对称 NAT，需 IPv6 或服务器中继",
        "other" => "对方未在线",
        _ => "连接受阻",
    }
}

impl YamabikoRoot {
    pub(crate) fn render_machines(
        &self,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mesh = &self.snap.mesh;
        let in_mesh = mesh.state != "off";
        let has_shared = !mesh.shared.is_empty();

        let mut root = div().flex().flex_col().gap(px(14.0));

        // 1. One-time Owner Key backup banner (mandatory acknowledgement)
        if let Some(ref owner_key) = self.snap.mesh_created_owner_key {
            let key_copy = owner_key.clone();
            root = root.child(
                div()
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(pal.danger_soft)
                    .border_1()
                    .border_color(pal.danger)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.danger)
                                    .child("⚠ 请立即备份网络根密钥（仅显示一次，永不落盘）"),
                            )
                            .child(
                                div()
                                    .id("mesh-owner-key-dismiss")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .rounded(px(8.0))
                                    .bg(pal.danger)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.backend.dismiss_owner_key();
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("我已安全保存"),
                            ),
                    )
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(8.0))
                            .bg(pal.card_bg)
                            .border_1()
                            .border_color(pal.border)
                            .text_size(px(12.0))
                            .text_color(pal.text_primary)
                            .child(owner_key.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .id("mesh-owner-key-copy")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .bg(pal.card_bg)
                                    .border_1()
                                    .border_color(pal.border)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            key_copy.clone(),
                                        ));
                                        this.backend.show_toast("已复制网络根密钥 tsubasa-owner:");
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("复制根密钥"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child("仅显示一次，请妥善保存。"),
                            ),
                    ),
            );
        }

        // 2. Onboarding (not in owner mesh yet)
        if !in_mesh {
            root = root.child(self.render_mesh_onboarding(pal, cx));
        } else {
            // 3. Active Mesh Status & Toolbar
            root = root.child(self.render_mesh_header_card(pal, cx));

            // 4. Exit Picker (`Direct`, `NAME.internal`, `BY>NAME.internal`)
            root = root.child(self.render_mesh_exit_picker(pal, cx));

            // 5. Invite / Share drawer (when toggled or ticket generated)
            if self.show_mesh_invite_panel || self.snap.mesh_ticket.is_some() {
                root = root.child(self.render_mesh_invite_share_panel(pal, cx));
            }

            // 6. Remove Machine Confirmation Card (when preview active)
            if let Some(ref preview) = self.snap.mesh_remove_preview {
                root = root.child(self.render_mesh_remove_card(preview, pal, cx));
            }

            // 7. Remote Node Inspector Panel (`/at/NAME/...`)
            if let Some(ref remote) = self.snap.mesh_remote {
                root = root.child(self.render_mesh_remote_inspector(remote, pal, cx));
            }

            // 8. Owner Network Peer List
            root = root.child(self.render_mesh_peer_list(pal, cx));

            // 9. Pending 24h Invitations
            if !mesh.invitations.is_empty() {
                root = root.child(self.render_mesh_invitations(pal, cx));
            }
        }

        // 10. Guest Shares (`Shared by others`)
        if has_shared {
            root = root.child(self.render_mesh_shared_networks(pal, cx));
        }

        root
    }

    fn render_mesh_onboarding(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.snap.mesh_busy;
        let name_preview = {
            let raw = self.mesh_name_field.read(cx).text();
            let clean = tsubasa_core::mesh::sanitize_label(&raw);
            format!("{clean}.internal")
        };

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .p(px(18.0))
                    .rounded(px(14.0))
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.border)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.text_primary)
                            .child("Mesh 私有组网"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .w(px(260.0))
                                    .child(self.mesh_name_field.clone()),
                            )
                            .child(
                                div()
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .bg(pal.subcard_bg)
                                    .text_size(px(12.0))
                                    .text_color(pal.accent)
                                    .child(name_preview),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(14.0))
                    // Left: Join / Receive Share
                    .child(
                        div()
                            .flex_1()
                            .p(px(18.0))
                            .rounded(px(14.0))
                            .bg(pal.card_bg)
                            .border_1()
                            .border_color(pal.border)
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.text_primary)
                                    .child("加入网络 / 接收共享"),
                            )
                            .child(self.mesh_join_field.clone())
                            .child(
                                div()
                                    .id("mesh-join-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .h(px(36.0))
                                    .px(px(18.0))
                                    .rounded(px(9.0))
                                    .bg(pal.accent)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let raw = this.mesh_join_field.read(cx).text();
                                        let line = extract_join_or_share(&raw);
                                        let name = this.mesh_name_field.read(cx).text();
                                        if line.is_empty() {
                                            this.backend.show_toast("请粘贴 tsubasa-join: 或 tsubasa-share: 链接");
                                        } else {
                                            this.backend.trigger_mesh_join(line, name);
                                            this.mesh_join_field.update(cx, |f, cx| f.set_text("", cx));
                                        }
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child(if busy { "处理中…" } else { "加入 Mesh" }),
                            ),
                    )
                    // Right: Create new network
                    .child(
                        div()
                            .flex_1()
                            .p(px(18.0))
                            .rounded(px(14.0))
                            .bg(pal.card_bg)
                            .border_1()
                            .border_color(pal.border)
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.text_primary)
                                    .child("创建新网络"),
                            )
                            .child(div().flex_1())
                            .child(
                                div()
                                    .id("mesh-create-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .h(px(36.0))
                                    .px(px(18.0))
                                    .rounded(px(9.0))
                                    .bg(pal.subcard_bg)
                                    .border_1()
                                    .border_color(pal.accent)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let name = this.mesh_name_field.read(cx).text();
                                        this.backend.trigger_mesh_create(name);
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child(if busy { "创建中…" } else { "＋ 创建新网络" }),
                            ),
                    ),
            )
    }

    fn render_mesh_header_card(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let mesh = &self.snap.mesh;
        let (st_bg, st_fg, st_lbl) = match mesh.state.as_str() {
            "in" => (pal.ok_soft, pal.ok, "● 已加入"),
            "coming" => (rgba(0xF5A52424), pal.warn, "● 加入同步中…"),
            "late" => (pal.danger_soft, pal.danger, "● 邀请已过期"),
            "out" => (pal.danger_soft, pal.danger, "● 已被移出"),
            _ => (pal.subcard_bg, pal.text_secondary, "● 未加入"),
        };
        let find_on = mesh.find_enabled;
        let self_fqdn = format!("{}.internal", mesh.self_name);
        let total_nodes = mesh.nodes.len();
        let online_nodes = mesh.nodes.iter().filter(|n| n.is_self || n.online).count();
        let self_lost = mesh.self_lost.clone();

        div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(17.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.text_primary)
                                    .child(self_fqdn),
                            )
                            .child(
                                div()
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded_full()
                                    .bg(st_bg)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(st_fg)
                                    .child(st_lbl),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(6.0))
                                    .bg(pal.subcard_bg)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_secondary)
                                    .child(format!("在线 {online_nodes} / {total_nodes}")),
                            )
                            .when(!mesh.self_inside_ip.is_empty(), |el| {
                                el.child(
                                    div()
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(6.0))
                                        .bg(pal.subcard_bg)
                                        .text_size(px(11.5))
                                        .text_color(pal.text_secondary)
                                        .child(mesh.self_inside_ip.clone()),
                                )
                            })
                            .when_some(self_lost, |el, lost| {
                                let (bg, fg) = if lost == "network" {
                                    (pal.danger_soft, pal.danger)
                                } else {
                                    (rgba(0xF5A52424), pal.warn)
                                };
                                el.child(
                                    div()
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(6.0))
                                        .bg(bg)
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(fg)
                                        .child(format!("⚠ {}", mesh_lost_label(&lost))),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("mesh-toggle-find")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(10.0))
                                    .py(px(5.5))
                                    .rounded(px(8.0))
                                    .bg(if find_on { pal.accent_soft } else { pal.subcard_bg })
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if find_on { pal.accent } else { pal.text_secondary })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.backend.trigger_mesh_set_find(!find_on);
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child(if find_on { "DHT 发现：开" } else { "DHT 发现：关" }),
                            )
                            .child(
                                div()
                                    .id("mesh-open-invite")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(5.5))
                                    .rounded(px(8.0))
                                    .bg(pal.accent)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_mesh_invite_panel = !this.show_mesh_invite_panel;
                                        cx.notify();
                                    }))
                                    .child("＋ 邀请 / 共享"),
                            )
                            .child(
                                div()
                                    .id("mesh-leave-owner")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(10.0))
                                    .py(px(5.5))
                                    .rounded(px(8.0))
                                    .bg(pal.danger_soft)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.danger)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.backend.trigger_mesh_leave(None);
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("退出网络"),
                            ),
                    ),
            )
    }

    fn render_mesh_exit_picker(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let mesh = &self.snap.mesh;
        let active = mesh.active_exit.as_str();

        // Collect all exit-capable peers and relay-capable peers.
        let exits: Vec<&MeshPeerView> = mesh
            .nodes
            .iter()
            .filter(|n| !n.is_self && n.can_exit)
            .chain(
                mesh.shared
                    .iter()
                    .flat_map(|s| s.nodes.iter())
                    .filter(|n| !n.is_self && n.can_exit),
            )
            .collect();
        let relays: Vec<&MeshPeerView> = mesh
            .nodes
            .iter()
            .filter(|n| !n.is_self && n.can_relay)
            .collect();

        let mut pills: Vec<(String, String, bool)> = Vec::new();
        pills.push((
            String::new(),
            "直连 (Direct / 仅内网)".into(),
            active.is_empty(),
        ));
        for ex in &exits {
            let direct_spec = format!("{}.internal", ex.name);
            pills.push((
                direct_spec.clone(),
                format!("{} (自动)", direct_spec),
                active.eq_ignore_ascii_case(&direct_spec),
            ));
            for rel in &relays {
                if rel.id != ex.id {
                    let via_spec = format!("{}>{}.internal", rel.name, ex.name);
                    pills.push((
                        via_spec.clone(),
                        format!("{} (2跳盲中继)", via_spec),
                        active.eq_ignore_ascii_case(&via_spec),
                    ));
                }
            }
        }

        div()
            .p(px(14.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(9.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("出口路由"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_secondary)
                            .child(if active.is_empty() {
                                "当前：Direct".to_string()
                            } else {
                                format!("当前：{active}")
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(7.0))
                    .children(pills.into_iter().enumerate().map(|(idx, (spec, label, sel))| {
                        let spec_click = spec.clone();
                        div()
                            .id(SharedString::from(format!("mesh-exit-opt-{idx}")))
                            .cursor(CursorStyle::PointingHand)
                            .px(px(11.0))
                            .py(px(5.5))
                            .rounded(px(8.0))
                            .bg(if sel { pal.accent } else { pal.subcard_bg })
                            .text_size(px(12.0))
                            .font_weight(if sel {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(if sel {
                                rgb(0xFFFFFF)
                            } else {
                                pal.text_primary
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.backend.trigger_mesh_set_exit(spec_click.clone());
                                this.refresh_snapshot(cx);
                            }))
                            .child(label)
                    })),
            )
    }

    fn render_mesh_invite_share_panel(
        &self,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mode = self.mesh_invite_mode.as_str(); // "own" | "server" | "share" | "receive"
        let mode_pill = |id: &'static str, key: &'static str, label: &'static str| {
            let active = mode == key;
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(11.0))
                .py(px(5.0))
                .rounded(px(7.0))
                .bg(if active { pal.accent } else { pal.subcard_bg })
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if active {
                    rgb(0xFFFFFF)
                } else {
                    pal.text_secondary
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.mesh_invite_mode = key.into();
                    cx.notify();
                }))
                .child(label)
        };

        let mut card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.accent)
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(mode_pill("mesh-inv-own", "own", "邀请个人设备"))
                            .child(mode_pill("mesh-inv-srv", "server", "邀请服务器"))
                            .child(mode_pill("mesh-inv-share", "share", "共享服务 (访客)"))
                            .child(mode_pill("mesh-inv-recv", "receive", "接收他人共享")),
                    )
                    .child(
                        div()
                            .id("mesh-inv-close")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(pal.subcard_bg)
                            .text_size(px(11.5))
                            .text_color(pal.text_secondary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_mesh_invite_panel = false;
                                this.backend.dismiss_generated_ticket();
                                this.refresh_snapshot(cx);
                            }))
                            .child("关闭"),
                    ),
            );

        match mode {
            "own" => {
                card = card.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(pal.text_secondary)
                                .child("24 小时单机有效，附带二维码"),
                        )
                        .child(
                            div()
                                .id("mesh-gen-own")
                                .cursor(CursorStyle::PointingHand)
                                .px(px(14.0))
                                .py(px(7.0))
                                .rounded(px(8.0))
                                .bg(pal.accent)
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xFFFFFF))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.backend.trigger_mesh_invite(false, String::new());
                                    this.refresh_snapshot(cx);
                                }))
                                .child("生成邀请码"),
                        ),
                );
            }
            "server" => {
                card = card.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_secondary)
                                .child("公网地址 (IP:Port)"),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(div().flex_1().child(self.mesh_invite_at_field.clone()))
                                .child(
                                    div()
                                        .id("mesh-gen-server")
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(14.0))
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(pal.accent)
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(0xFFFFFF))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let at = this.mesh_invite_at_field.read(cx).text();
                                            this.backend.trigger_mesh_invite(true, at);
                                            this.refresh_snapshot(cx);
                                        }))
                                        .child("生成服务器邀请"),
                                ),
                        ),
                );
            }
            "share" => {
                card = card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(div().w(px(180.0)).child(self.mesh_share_target_field.clone()))
                        .child(div().flex_1().child(self.mesh_share_what_field.clone()))
                        .child(
                            div()
                                .id("mesh-gen-share")
                                .cursor(CursorStyle::PointingHand)
                                .px(px(14.0))
                                .py(px(7.0))
                                .rounded(px(8.0))
                                .bg(pal.accent)
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xFFFFFF))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let target = this.mesh_share_target_field.read(cx).text();
                                    let target = if target.trim().is_empty() {
                                        this.snap.mesh.self_name.clone()
                                    } else {
                                        target.trim().to_string()
                                    };
                                    let whats: Vec<String> = this
                                        .mesh_share_what_field
                                        .read(cx)
                                        .text()
                                        .split([',', ' '])
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    this.backend.trigger_mesh_share(target, whats);
                                    this.refresh_snapshot(cx);
                                }))
                                .child("生成共享码"),
                        ),
                );
            }
            _ => {
                card = card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(div().flex_1().child(self.mesh_join_field.clone()))
                        .child(
                            div()
                                .id("mesh-recv-share-btn")
                                .cursor(CursorStyle::PointingHand)
                                .px(px(14.0))
                                .py(px(7.0))
                                .rounded(px(8.0))
                                .bg(pal.accent)
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xFFFFFF))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let raw = this.mesh_join_field.read(cx).text();
                                    let line = extract_join_or_share(&raw);
                                    let name = this.snap.mesh.self_name.clone();
                                    if !line.is_empty() {
                                        this.backend.trigger_mesh_join(line, name);
                                        this.mesh_join_field.update(cx, |f, cx| f.set_text("", cx));
                                    }
                                    this.refresh_snapshot(cx);
                                }))
                                .child("添加共享"),
                        ),
                );
            }
        }

        if let Some(ref ticket) = self.snap.mesh_ticket {
            card = card.child(self.render_ticket_card(ticket, pal, cx));
        }

        card
    }

    fn render_ticket_card(
        &self,
        ticket: &GeneratedTicket,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let line_copy = ticket.line.clone();
        let cmd_copy = if !ticket.server_cmd.is_empty() {
            ticket.server_cmd.clone()
        } else {
            format!("tsubasa-tun mesh join /etc/tsubasa/mesh {}", ticket.line)
        };
        let title = if ticket.is_share {
            "访客共享 · 24h 有效"
        } else if ticket.is_server {
            "服务器邀请 · 24h 有效"
        } else {
            "设备邀请 · 24h 有效"
        };

        div()
            .p(px(14.0))
            .rounded(px(12.0))
            .bg(pal.subcard_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .items_start()
            .gap(px(16.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.text_primary)
                            .child(title),
                    )
                    .child(
                        div()
                            .p(px(9.0))
                            .rounded(px(8.0))
                            .bg(pal.card_bg)
                            .border_1()
                            .border_color(pal.border)
                            .text_size(px(11.0))
                            .text_color(pal.text_primary)
                            .child(ticket.line.clone()),
                    )
                    .when(ticket.is_server, |el| {
                        el.child(
                            div()
                                .p(px(9.0))
                                .rounded(px(8.0))
                                .bg(pal.card_bg)
                                .border_1()
                                .border_color(pal.border)
                                .text_size(px(11.0))
                                .text_color(pal.text_secondary)
                                .child(cmd_copy.clone()),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("mesh-ticket-copy-line")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(5.5))
                                    .rounded(px(7.0))
                                    .bg(pal.accent)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            line_copy.clone(),
                                        ));
                                        this.backend.show_toast("已复制邀请链接");
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("复制邀请链接"),
                            )
                            .when(ticket.is_server, |el| {
                                el.child(
                                    div()
                                        .id("mesh-ticket-copy-cli")
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(12.0))
                                        .py(px(5.5))
                                        .rounded(px(7.0))
                                        .bg(pal.card_bg)
                                        .border_1()
                                        .border_color(pal.border)
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.text_primary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                cmd_copy.clone(),
                                            ));
                                            this.backend.show_toast("已复制 CLI 加入命令");
                                            this.refresh_snapshot(cx);
                                        }))
                                        .child("复制 CLI 命令"),
                                )
                            }),
                    ),
            )
            .when_some(ticket.qr.clone(), |el, qr| {
                el.child(render_qr_matrix(&qr))
            })
    }

    fn render_mesh_peer_list(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let nodes = &self.snap.mesh.nodes;
        let online_count = nodes.iter().filter(|n| n.is_self || n.online).count();
        let active_exit = &self.snap.mesh.active_exit;

        div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.text_primary)
                            .child(format!("网络成员 · 在线 {online_count} / {}", nodes.len())),
                    )
                    .child(
                        div()
                            .id("mesh-refresh-btn")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(10.0))
                            .py(px(4.5))
                            .rounded(px(7.0))
                            .bg(pal.subcard_bg)
                            .text_size(px(11.5))
                            .text_color(pal.text_secondary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.backend.trigger_mesh_refresh();
                                this.refresh_snapshot(cx);
                            }))
                            .child("↻ 刷新"),
                    ),
            )
            .children(nodes.iter().enumerate().map(|(idx, node)| {
                let status_dot = if node.is_self || (node.online && node.direct) {
                    pal.ok
                } else if node.online {
                    pal.warn
                } else if node.lost.as_deref() == Some("network") {
                    pal.danger
                } else if node.lost.as_deref() == Some("routers") {
                    pal.warn
                } else {
                    pal.text_tertiary
                };
                let conn_sub = if node.is_self {
                    "本机 · 直连".to_string()
                } else if node.online && node.direct {
                    match node.rtt_ms {
                        Some(ms) => format!("直连 · {ms} ms"),
                        None => "直连".to_string(),
                    }
                } else if node.online {
                    let via = node.via_name.as_deref().unwrap_or("relay");
                    match node.rtt_ms {
                        Some(ms) => format!("经 {via} 中继 · {ms} ms"),
                        None => format!("经 {via} 中继"),
                    }
                } else if let Some(ref lost) = node.lost {
                    format!("离线 · {}", mesh_lost_label(lost))
                } else {
                    "离线".to_string()
                };
                let sub_color = if !node.is_self && !node.online {
                    match node.lost.as_deref() {
                        Some("network") => pal.danger,
                        Some("routers") => pal.warn,
                        _ => pal.text_secondary,
                    }
                } else {
                    pal.text_secondary
                };

                let is_active_exit = active_exit.eq_ignore_ascii_case(&node.fqdn);
                let name_inspect = node.name.clone();
                let name_exit = node.fqdn.clone();
                let name_share = node.name.clone();
                let name_remove = node.name.clone();

                let mut badges: Vec<(&'static str, bool)> = Vec::new();
                if node.is_guest {
                    badges.push(("Guest", false));
                }
                if node.can_relay {
                    badges.push(("Relay", true));
                }
                if node.can_exit {
                    badges.push(("Exit", true));
                }
                if node.can_manage {
                    badges.push(("Manage", false));
                }
                if node.can_admit {
                    badges.push(("Admit", false));
                }

                div()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(pal.subcard_bg)
                    .border_1()
                    .border_color(if is_active_exit { pal.accent } else { pal.border })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .min_w_0()
                            .child(div().w(px(9.0)).h(px(9.0)).rounded_full().bg(status_dot))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_size(px(13.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(pal.text_primary)
                                                    .child(node.fqdn.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(pal.text_secondary)
                                                    .child(node.inside_ip.clone()),
                                            )
                                            .children(badges.into_iter().map(|(b, hi)| {
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.5))
                                                    .rounded(px(5.0))
                                                    .bg(if hi {
                                                        pal.accent_soft
                                                    } else {
                                                        pal.card_bg
                                                    })
                                                    .text_size(px(10.5))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(if hi {
                                                        pal.accent
                                                    } else {
                                                        pal.text_secondary
                                                    })
                                                    .child(b)
                                            })),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(sub_color)
                                            .child(if node.runs.is_empty() {
                                                conn_sub
                                            } else {
                                                format!("{} · {}", conn_sub, node.runs)
                                            }),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .when(!node.is_self && node.can_exit, |el| {
                                let target_exit = if is_active_exit {
                                    String::new()
                                } else {
                                    name_exit.clone()
                                };
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("mesh-peer-exit-{idx}")))
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(9.0))
                                        .py(px(4.5))
                                        .rounded(px(7.0))
                                        .bg(if is_active_exit {
                                            pal.accent
                                        } else {
                                            pal.card_bg
                                        })
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(if is_active_exit {
                                            rgb(0xFFFFFF)
                                        } else {
                                            pal.text_primary
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.backend
                                                .trigger_mesh_set_exit(target_exit.clone());
                                            this.refresh_snapshot(cx);
                                        }))
                                        .child(if is_active_exit { "当前出口" } else { "设为出口" }),
                                )
                            })
                            .when(!node.is_guest, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("mesh-peer-share-{idx}")))
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(9.0))
                                        .py(px(4.5))
                                        .rounded(px(7.0))
                                        .bg(pal.card_bg)
                                        .text_size(px(11.5))
                                        .text_color(pal.text_secondary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.show_mesh_invite_panel = true;
                                            this.mesh_invite_mode = "share".into();
                                            this.mesh_share_target_field.update(cx, |f, cx| {
                                                f.set_text(name_share.clone(), cx);
                                            });
                                            cx.notify();
                                        }))
                                        .child("共享"),
                                )
                            })
                            .when(!node.is_self && !node.is_guest, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("mesh-peer-inspect-{idx}")))
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(9.0))
                                        .py(px(4.5))
                                        .rounded(px(7.0))
                                        .bg(pal.accent_soft)
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.accent)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.backend.trigger_mesh_remote_inspect(
                                                name_inspect.clone(),
                                                "about".into(),
                                            );
                                            this.refresh_snapshot(cx);
                                        }))
                                        .child("远程管理"),
                                )
                            })
                            .when(!node.is_self, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("mesh-peer-rm-{idx}")))
                                        .cursor(CursorStyle::PointingHand)
                                        .px(px(9.0))
                                        .py(px(4.5))
                                        .rounded(px(7.0))
                                        .bg(pal.danger_soft)
                                        .text_size(px(11.5))
                                        .text_color(pal.danger)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.backend
                                                .trigger_mesh_preview_remove(name_remove.clone());
                                            this.refresh_snapshot(cx);
                                        }))
                                        .child("移除"),
                                )
                            }),
                    )
            }))
    }

    fn render_mesh_invitations(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .p(px(14.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(pal.text_primary)
                    .child(format!("待使用邀请 / 共享 ({})", self.snap.mesh.invitations.len())),
            )
            .children(self.snap.mesh.invitations.iter().enumerate().map(|(i, inv)| {
                let id_withdraw = inv.id.clone();
                let desc = if inv.is_guest {
                    format!("访客共享 · {}", inv.grants.join(", "))
                } else {
                    format!("成员邀请 · {}", inv.rights)
                };
                let inv_lost = inv.lost.clone();
                div()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(8.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_primary)
                                    .child(format!("{} · {}", &inv.id[..inv.id.len().min(8)], desc)),
                            )
                            .when_some(inv_lost, |el, lost| {
                                let (bg, fg) = if lost == "network" {
                                    (pal.danger_soft, pal.danger)
                                } else if lost == "routers" {
                                    (rgba(0xF5A52424), pal.warn)
                                } else {
                                    (pal.card_bg, pal.text_secondary)
                                };
                                el.child(
                                    div()
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(5.0))
                                        .bg(bg)
                                        .text_size(px(11.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(fg)
                                        .child(mesh_lost_label(&lost)),
                                )
                            }),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("mesh-inv-withdraw-{i}")))
                            .cursor(CursorStyle::PointingHand)
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(pal.danger_soft)
                            .text_size(px(11.5))
                            .text_color(pal.danger)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.backend.trigger_mesh_remove(
                                    id_withdraw.clone(),
                                    Vec::new(),
                                    String::new(),
                                );
                                this.refresh_snapshot(cx);
                            }))
                            .child("撤销"),
                    )
            }))
    }

    fn render_mesh_shared_networks(
        &self,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .p(px(14.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(pal.text_primary)
                    .child("他人共享"),
            )
            .children(self.snap.mesh.shared.iter().enumerate().map(|(i, sh)| {
                let sid_rm = sh.id.clone();
                let peer_summary = sh
                    .nodes
                    .iter()
                    .filter(|n| !n.is_self)
                    .map(|n| format!("{} ({})", n.fqdn, n.inside_ip))
                    .collect::<Vec<_>>()
                    .join(" · ");
                div()
                    .px(px(11.0))
                    .py(px(9.0))
                    .rounded(px(8.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child(if peer_summary.is_empty() {
                                        format!("共享实例 {} ({})", sh.id, sh.state)
                                    } else {
                                        peer_summary
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(pal.text_secondary)
                                    .child(format!("隔离目录 shared/{} · 本机名 {}", sh.id, sh.self_name)),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("mesh-shared-rm-{i}")))
                            .cursor(CursorStyle::PointingHand)
                            .px(px(10.0))
                            .py(px(4.5))
                            .rounded(px(7.0))
                            .bg(pal.danger_soft)
                            .text_size(px(11.5))
                            .text_color(pal.danger)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.backend.trigger_mesh_leave(Some(sid_rm.clone()));
                                this.refresh_snapshot(cx);
                            }))
                            .child("移除共享"),
                    )
            }))
    }

    fn render_mesh_remove_card(
        &self,
        preview: &RemovePreviewState,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let target = preview.target_name.clone();
        let stay_all: Vec<String> = preview.downstream.iter().map(|m| m.id.clone()).collect();
        let downstream_names: String = preview
            .downstream
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        div()
            .p(px(15.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.danger)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(13.5))
                    .font_weight(FontWeight::BOLD)
                    .text_color(pal.danger)
                    .child(format!("确认移出节点：{}.internal", preview.target_name)),
            )
            .when(!downstream_names.is_empty(), |el| {
                el.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_secondary)
                        .child(format!("下级节点将自动保留：{downstream_names}")),
                )
            })
            .child(self.mesh_owner_override_field.clone())
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("mesh-rm-confirm")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(14.0))
                            .py(px(6.5))
                            .rounded(px(8.0))
                            .bg(pal.danger)
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xFFFFFF))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let okey = this.mesh_owner_override_field.read(cx).text();
                                this.backend
                                    .trigger_mesh_remove(target.clone(), stay_all.clone(), okey);
                                this.mesh_owner_override_field
                                    .update(cx, |f, cx| f.set_text("", cx));
                                this.refresh_snapshot(cx);
                            }))
                            .child("确认吊销并移除"),
                    )
                    .child(
                        div()
                            .id("mesh-rm-cancel")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(12.0))
                            .py(px(6.5))
                            .rounded(px(8.0))
                            .bg(pal.subcard_bg)
                            .text_size(px(12.0))
                            .text_color(pal.text_secondary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.backend.dismiss_remove_preview();
                                this.refresh_snapshot(cx);
                            }))
                            .child("取消"),
                    ),
            )
    }

    fn render_mesh_remote_inspector(
        &self,
        remote: &RemoteInspectState,
        pal: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let target = remote.target_name.clone();
        let pane = remote.active_pane.as_str();

        let tab_btn = |id: &'static str, key: &'static str, label: &'static str| {
            let active = pane == key;
            let t = target.clone();
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(7.0))
                .bg(if active { pal.accent } else { pal.subcard_bg })
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if active {
                    rgb(0xFFFFFF)
                } else {
                    pal.text_secondary
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.backend
                        .trigger_mesh_remote_inspect(t.clone(), key.into());
                    this.refresh_snapshot(cx);
                }))
                .child(label)
        };

        let content = match pane {
            "things" => &remote.things_json,
            "connections" => &remote.connections_json,
            "logs" => &remote.logs_text,
            "settings" => &remote.settings_json,
            "update_check" => &remote.update_status,
            _ => &remote.about_json,
        };
        let display_text = if remote.busy {
            "查询中…".to_string()
        } else if let Some(ref err) = remote.last_error {
            format!("查询失败：{err}")
        } else if content.is_empty() {
            "暂无数据".to_string()
        } else {
            content.clone()
        };

        let target_upd = target.clone();
        let target_chk = target.clone();
        let target_rst = target.clone();

        div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.accent)
            .flex()
            .flex_col()
            .gap(px(11.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.accent)
                            .child(format!("远程管理 /at/{}.internal", remote.target_name)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("mesh-remote-check-upd")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(9.0))
                                    .py(px(4.5))
                                    .rounded(px(7.0))
                                    .bg(pal.subcard_bg)
                                    .text_size(px(11.5))
                                    .text_color(pal.text_primary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.backend.trigger_mesh_remote_inspect(
                                            target_chk.clone(),
                                            "update_check".into(),
                                        );
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("检查更新"),
                            )
                            .child(
                                div()
                                    .id("mesh-remote-trigger-upd")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(10.0))
                                    .py(px(4.5))
                                    .rounded(px(7.0))
                                    .bg(pal.accent_soft)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.accent)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.backend.trigger_mesh_remote_update(target_upd.clone());
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("远程升级 (60s回滚)"),
                            )
                            .child(
                                div()
                                    .id("mesh-remote-restart")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(9.0))
                                    .py(px(4.5))
                                    .rounded(px(7.0))
                                    .bg(pal.danger_soft)
                                    .text_size(px(11.5))
                                    .text_color(pal.danger)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.backend
                                            .trigger_mesh_remote_restart(target_rst.clone());
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("重启"),
                            )
                            .child(
                                div()
                                    .id("mesh-remote-close")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(9.0))
                                    .py(px(4.5))
                                    .rounded(px(7.0))
                                    .bg(pal.subcard_bg)
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.backend.close_remote_inspector();
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("关闭"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(tab_btn("mesh-rmt-about", "about", "概览"))
                    .child(tab_btn("mesh-rmt-things", "things", "本地服务"))
                    .child(tab_btn("mesh-rmt-conns", "connections", "活跃连接"))
                    .child(tab_btn("mesh-rmt-logs", "logs", "实时日志"))
                    .child(tab_btn("mesh-rmt-settings", "settings", "节点配置")),
            )
            .child(
                div()
                    .p(px(11.0))
                    .rounded(px(9.0))
                    .bg(pal.subcard_bg)
                    .border_1()
                    .border_color(pal.border)
                    .max_h(px(240.0))
                    .overflow_hidden()
                    .text_size(px(11.5))
                    .text_color(pal.text_primary)
                    .child(display_text),
            )
    }
}

/// Renders a pure-Rust `QrMatrix` natively in `gpui` (zero C or image dependencies).
fn render_qr_matrix(qr: &QrMatrix) -> impl IntoElement {
    let cell = (164.0 / (qr.size as f32).max(21.0)).clamp(2.4, 5.5);
    let dark = rgb(0x111111);
    let light = rgb(0xFFFFFF);

    div()
        .p(px(8.0))
        .rounded(px(10.0))
        .bg(light)
        .flex_shrink_0()
        .flex()
        .flex_col()
        .children((0..qr.size).map(move |y| {
            div()
                .flex()
                .flex_row()
                .children((0..qr.size).map(move |x| {
                    div()
                        .w(px(cell))
                        .h(px(cell))
                        .bg(if qr.get(x, y) { dark } else { light })
                }))
        }))
}
