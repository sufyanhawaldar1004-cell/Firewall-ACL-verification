import tkinter as tk
from tkinter import ttk, messagebox

import customtkinter as ctk
import ipaddress
import csv
import random
from datetime import datetime

import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


# Set modern dashboard window visuals
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class FirewallApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Firewall ACL Verification Platform")
        self.geometry("1200x800")

        # State Data Core Structures
        self.rules = [
            {
                "id": "R-001",
                "src": "10.0.1.0/24",
                "dst": "10.0.2.0/24",
                "port": "443",
                "proto": "TCP",
                "action": "ALLOW",
                "prio": 10,
                "status": "Clean",
                "note": "",
                "comment": "Internal HTTPS",
            },
            {
                "id": "R-002",
                "src": "192.168.0.0/16",
                "dst": "0.0.0.0/0",
                "port": "80",
                "proto": "TCP",
                "action": "ALLOW",
                "prio": 20,
                "status": "Warning",
                "note": "Overly broad",
                "comment": "Legacy HTTP",
            },
            {
                "id": "R-003",
                "src": "0.0.0.0/0",
                "dst": "10.0.5.10/32",
                "port": "22",
                "proto": "TCP",
                "action": "DENY",
                "prio": 5,
                "status": "Clean",
                "note": "",
                "comment": "Block SSH from any",
            },
            {
                "id": "R-004",
                "src": "10.0.3.0/24",
                "dst": "10.0.4.0/24",
                "port": "ANY",
                "proto": "ANY",
                "action": "ALLOW",
                "prio": 30,
                "status": "Conflict",
                "note": "Conflict with R-007",
                "comment": "",
            },
            {
                "id": "R-005",
                "src": "172.16.0.0/12",
                "dst": "10.0.0.0/8",
                "port": "3306",
                "proto": "TCP",
                "action": "DENY",
                "prio": 15,
                "status": "Clean",
                "note": "",
                "comment": "Block DB from RFC1918",
            },
            {
                "id": "R-007",
                "src": "10.0.3.0/24",
                "dst": "10.0.4.0/24",
                "port": "ANY",
                "proto": "ANY",
                "action": "DENY",
                "prio": 29,
                "status": "Conflict",
                "note": "Conflict with R-004",
                "comment": "",
            },
        ]
        self.rule_counter = 8
        self.logs = self.generate_mock_logs()
        self.change_requests = [
            {
                "id": "CR-101",
                "req": "admin",
                "desc": "Open port 8080 for webtest",
                "impact": "Medium",
                "status": "Pending",
            }
        ]

        # UI Layout Construction
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Sidebar Navigation Control
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        lbl_title = ctk.CTkLabel(
            self.sidebar,
            text="🛡️ NetACL Verify",
            font=ctk.CTkFont(size=18, weight="bold"),
        )
        # customtkinter widgets use standard tkinter pack options: padx/pady (not px/py)
        lbl_title.pack(padx=10, pady=20)


        self.tabs = [
            "Rule Review",
            "Traffic Simulator",
            "Log Analyzer",
            "Change Mgmt",
            "Metrics Metrics",
        ]
        self.tab_buttons = {}
        for tab in self.tabs:
            btn = ctk.CTkButton(
                self.sidebar,
                text=tab,
                anchor="w",
                fg_color="transparent",
                text_color="#A3A3A3",
                command=lambda t=tab: self.switch_view(t),
            )
            btn.pack(fill="x", padx=10, pady=5)

            self.tab_buttons[tab] = btn

        # Views Container
        self.container = ctk.CTkFrame(self)
        self.container.grid(row=0, column=1, sticky="nsew", padx=15, pady=15)
        self.container.grid_columnconfigure(0, weight=1)
        self.container.grid_rowconfigure(0, weight=1)

        self.views = {}
        self.init_rule_review_view()
        self.init_traffic_view()
        self.init_log_view()
        self.init_change_view()
        self.init_metrics_view()

        self.switch_view("Rule Review")
        self.recompute_analytics()

    def switch_view(self, target_name: str):
        for name, frame in self.views.items():
            frame.grid_forget()
            self.tab_buttons[name].configure(
                fg_color="transparent", text_color="#A3A3A3"
            )
        self.views[target_name].grid(row=0, column=0, sticky="nsew")
        self.tab_buttons[target_name].configure(
            fg_color="#1F538D", text_color="white"
        )

    def parse_cidr(self, ip_str: str):
        if "/" not in ip_str:
            ip_str += "/32"
        return ipaddress.ip_network(ip_str, strict=False)

    # ═════════════════════════════════════════════════════════════════════════
    # RULE REVIEW TAB
    # ═════════════════════════════════════════════════════════════════════════
    def init_rule_review_view(self):
        view = ctk.CTkFrame(self.container, fg_color="transparent")
        self.views["Rule Review"] = view
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)

        # Summary Header Row
        summary_bar = ctk.CTkFrame(view, height=60)
        summary_bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        self.lbl_total_rules = ctk.CTkLabel(summary_bar, text="Total Rules: 0", width=150)
        self.lbl_total_rules.pack(side="left", padx=15)
        self.lbl_conflicts = ctk.CTkLabel(
            summary_bar,
            text="Conflicts: 0",
            text_color="#E24B4A",
            width=150,
        )
        self.lbl_conflicts.pack(side="left", padx=15)

        # Rule Form Management
        form_frame = ctk.CTkFrame(view)
        form_frame.grid(row=2, column=0, sticky="ew", pady=(10, 0), padx=5)

        self.ent_src = ctk.CTkEntry(
            form_frame,
            placeholder_text="Src Network (e.g. 10.0.1.0/24)",
            width=180,
        )
        self.ent_src.grid(row=0, column=0, padx=5, pady=10)
        self.ent_dst = ctk.CTkEntry(
            form_frame,
            placeholder_text="Dst Network (e.g. 0.0.0.0/0)",
            width=180,
        )
        self.ent_dst.grid(row=0, column=1, padx=5, pady=10)
        self.ent_port = ctk.CTkEntry(
            form_frame,
            placeholder_text="Port (e.g. 443)",
            width=80,
        )
        self.ent_port.grid(row=0, column=2, padx=5, pady=10)

        self.sel_proto = ctk.CTkOptionMenu(
            form_frame, values=["TCP", "UDP", "ICMP", "ANY"], width=90
        )
        self.sel_proto.grid(row=0, column=3, padx=5, pady=10)
        self.sel_action = ctk.CTkOptionMenu(
            form_frame, values=["ALLOW", "DENY", "LOG"], width=100
        )
        self.sel_action.grid(row=0, column=4, padx=5, pady=10)

        self.ent_prio = ctk.CTkEntry(
            form_frame,
            placeholder_text="Priority",
            width=70,
        )
        self.ent_prio.insert(0, "100")
        self.ent_prio.grid(row=0, column=5, padx=5, pady=10)

        btn_add = ctk.CTkButton(
            form_frame,
            text="Add Rule",
            width=100,
            fg_color="#1D9E75",
            command=self.add_acl_rule,
        )
        btn_add.grid(row=0, column=6, padx=5, pady=10)

        # Rule Inventory Table
        table_frame = ctk.CTkFrame(view)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=5)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#2B2B2B",
            foreground="white",
            fieldbackground="#2B2B2B",
            borderwidth=0,
            rowheight=25,
        )
        style.map("Treeview", background=[("selected", "#1F538D")])

        self.rule_tree = ttk.Treeview(
            table_frame,
            columns=("id", "src", "dst", "port", "proto", "action", "prio", "status"),
            show="headings",
        )
        for col in ("id", "src", "dst", "port", "proto", "action", "prio", "status"):
            self.rule_tree.heading(col, text=col.upper())
            self.rule_tree.column(col, anchor="center", width=110)
        self.rule_tree.pack(fill="both", expand=True, padx=5, pady=5)

        btn_del = ctk.CTkButton(
            view,
            text="Remove Selected Rule",
            fg_color="#E24B4A",
            command=self.delete_acl_rule,
        )
        btn_del.grid(row=3, column=0, sticky="w", pady=5, padx=5)

    def populate_rule_table(self):
        self.rule_tree.delete(*self.rule_tree.get_children())
        for r in self.rules:
            self.rule_tree.insert(
                "",
                "end",
                values=(
                    r["id"],
                    r["src"],
                    r["dst"],
                    r["port"],
                    r["proto"],
                    r["action"],
                    r["prio"],
                    f"{r['status']} {r['note']}",
                ),
            )

    def add_acl_rule(self):
        try:
            src = self.ent_src.get().strip()
            dst = self.ent_dst.get().strip()
            port = self.ent_port.get().strip()
            proto = self.sel_proto.get()
            action = self.sel_action.get()
            prio = int(self.ent_prio.get())

            # Structural validation
            self.parse_cidr(src)
            self.parse_cidr(dst)

            r_id = f"R-0{self.rule_counter:02d}"
            self.rule_counter += 1

            new_rule = {
                "id": r_id,
                "src": src,
                "dst": dst,
                "port": port,
                "proto": proto,
                "action": action,
                "prio": prio,
                "status": "Clean",
                "note": "",
                "comment": "",
            }
            self.rules.append(new_rule)
            self.recompute_analytics()
            messagebox.showinfo(
                "Success", f"Rule {r_id} successfully appended to matrix pipeline."
            )
        except Exception as e:
            messagebox.showerror(
                "Validation Error", f"Network values parsing failed: {str(e)}"
            )

    def delete_acl_rule(self):
        selected = self.rule_tree.selection()
        if not selected:
            return
        item_vals = self.rule_tree.item(selected[0])["values"]
        self.rules = [r for r in self.rules if r["id"] != item_vals[0]]
        self.recompute_analytics()

    def recompute_analytics(self):
        # Shadowing and structural conflict algorithm
        for i, r1 in enumerate(self.rules):
            r1["status"] = "Clean"
            r1["note"] = ""

            try:
                net_src1 = self.parse_cidr(r1["src"])
                net_dst1 = self.parse_cidr(r1["dst"])
            except Exception:
                continue

            for j, r2 in enumerate(self.rules):
                if i == j:
                    continue

                try:
                    net_src2 = self.parse_cidr(r2["src"])
                    net_dst2 = self.parse_cidr(r2["dst"])
                except Exception:
                    continue

                src_overlap = net_src1.subnet_of(net_src2) or net_src2.subnet_of(net_src1)
                dst_overlap = net_dst1.subnet_of(net_dst2) or net_dst2.subnet_of(net_dst1)
                proto_match = (
                    r1["proto"] == r2["proto"] or r1["proto"] == "ANY" or r2["proto"] == "ANY"
                )
                port_match = (
                    r1["port"] == r2["port"] or r1["port"] == "ANY" or r2["port"] == "ANY"
                )

                if src_overlap and dst_overlap and proto_match and port_match:
                    if r1["action"] != r2["action"]:
                        if r1["prio"] > r2["prio"]:
                            r1["status"] = "Shadowed"
                            r1["note"] = f"by {r2['id']}"
                        else:
                            r1["status"] = "Conflict"
                            r1["note"] = f"with {r2['id']}"
                    elif r1["prio"] > r2["prio"]:
                        r1["status"] = "Redundant"
                        r1["note"] = f"covers {r2['id']}"

        self.lbl_total_rules.configure(text=f"Total Rules: {len(self.rules)}")
        self.lbl_conflicts.configure(
            text=f"Active Risks/Conflicts: {len([r for r in self.rules if r['status'] in ['Conflict', 'Shadowed']])}"
        )
        self.populate_rule_table()

    # ═════════════════════════════════════════════════════════════════════════
    # TRAFFIC SIMULATOR TAB
    # ═════════════════════════════════════════════════════════════════════════
    def init_traffic_view(self):
        view = ctk.CTkFrame(self.container, fg_color="transparent")
        self.views["Traffic Simulator"] = view

        lbl_info = ctk.CTkLabel(
            view,
            text="Layer-4 Pipeline Packet Inspector Trace",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        lbl_info.pack(anchor="w", pady=10)

        sim_form = ctk.CTkFrame(view)
        sim_form.pack(fill="x", pady=5)

        self.sim_src = ctk.CTkEntry(sim_form, placeholder_text="Packet Source IP", width=150)
        self.sim_src.insert(0, "10.0.1.5")
        self.sim_src.grid(row=0, column=0, padx=10, pady=10)

        self.sim_dst = ctk.CTkEntry(sim_form, placeholder_text="Packet Dest IP", width=150)
        self.sim_dst.insert(0, "10.0.2.20")
        self.sim_dst.grid(row=0, column=1, padx=10, pady=10)

        self.sim_port = ctk.CTkEntry(sim_form, placeholder_text="Target Port", width=100)
        self.sim_port.insert(0, "443")
        self.sim_port.grid(row=0, column=2, padx=10, pady=10)

        self.sim_proto = ctk.CTkOptionMenu(sim_form, values=["TCP", "UDP", "ICMP"], width=90)
        self.sim_proto.grid(row=0, column=3, padx=10, pady=10)

        btn_trace = ctk.CTkButton(
            sim_form,
            text="Trace Route Path",
            fg_color="#1F538D",
            command=self.execute_packet_trace,
        )
        btn_trace.grid(row=0, column=4, padx=10, pady=10)

        self.txt_trace_output = ctk.CTkTextbox(
            view, font=ctk.CTkFont(family="monospace", size=12)
        )
        self.txt_trace_output.pack(fill="both", expand=True, pady=10)

    def execute_packet_trace(self):
        src = self.sim_src.get().strip()
        dst = self.sim_dst.get().strip()
        port = self.sim_port.get().strip()
        proto = self.sim_proto.get()

        try:
            packet_src = ipaddress.ip_address(src)
            packet_dst = ipaddress.ip_address(dst)
        except Exception as e:
            self.txt_trace_output.insert(
                "end", f"[!] Parsing failure: Illegal structural input addresses. {e}\n"
            )
            return

        self.txt_trace_output.delete("1.0", "end")
        self.txt_trace_output.insert(
            "end",
            f"[*] Evaluation matrix tracing initialized for packet: {src} -> {dst}:{port} [{proto}]\n",
        )
        self.txt_trace_output.insert("end", "=" * 80 + "\n")

        triggered = False
        sorted_rules = sorted(self.rules, key=lambda x: x["prio"])

        for r in sorted_rules:
            try:
                net_src = self.parse_cidr(r["src"])
                net_dst = self.parse_cidr(r["dst"])
            except Exception:
                continue

            src_match = packet_src in net_src
            dst_match = packet_dst in net_dst
            proto_match = r["proto"] == "ANY" or r["proto"] == proto
            port_match = r["port"] == "ANY" or r["port"] == port

            self.txt_trace_output.insert(
                "end",
                f" -> Checking Rule {r['id']} (Priority {r['prio']}): ",
            )

            if src_match and dst_match and proto_match and port_match:
                self.txt_trace_output.insert(
                    "end",
                    f"🎯 MATCH FOUND! Policy decision applied: [{r['action']}]\n",
                )
                triggered = True
                break

            reasons = []
            if not src_match:
                reasons.append("Source out-of-bounds")
            if not dst_match:
                reasons.append("Destination out-of-bounds")
            if not proto_match:
                reasons.append("Protocol mismatch")
            if not port_match:
                reasons.append("Port boundary failure")

            self.txt_trace_output.insert("end", f"Skipped ({', '.join(reasons)})\n")

        if not triggered:
            self.txt_trace_output.insert("end", "=" * 80 + "\n")
            self.txt_trace_output.insert(
                "end", "⚠️ DEFAULT DROP ENFORCED: Packet does not hit any policy ACL.\n"
            )

    # ═════════════════════════════════════════════════════════════════════════
    # LOG ANALYZER TAB
    # ═════════════════════════════════════════════════════════════════════════
    def init_log_view(self):
        view = ctk.CTkFrame(self.container, fg_color="transparent")
        self.views["Log Analyzer"] = view
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)

        tools_row = ctk.CTkFrame(view)
        tools_row.grid(row=0, column=0, pady=5)


        btn_csv = ctk.CTkButton(tools_row, text="Export CSV Logs", command=self.export_logs_to_csv)
        btn_csv.pack(side="right", padx=10, pady=5)

        self.log_tree = ttk.Treeview(
            view,
            columns=("time", "src", "dst", "port", "proto", "action"),
            show="headings",
        )
        for col in ("time", "src", "dst", "port", "proto", "action"):
            self.log_tree.heading(col, text=col.upper())
            self.log_tree.column(col, anchor="center")
        self.log_tree.grid(row=1, column=0, sticky="nsew", padx=5, pady=5)

        for l in self.logs:
            self.log_tree.insert("", "end", values=(l[0], l[1], l[2], l[3], l[4], l[5]))

    def generate_mock_logs(self):
        logs = []
        for _ in range(50):
            logs.append(
                [
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    f"10.0.1.{random.randint(1, 254)}",
                    f"10.0.2.{random.randint(1, 254)}",
                    random.choice(["443", "80", "22", "8080"]),
                    "TCP",
                    random.choice(["ALLOW", "DENY"]),
                ]
            )
        return logs

    def export_logs_to_csv(self):
        with open("firewall_audit_dump.csv", "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "Source", "Destination", "Port", "Protocol", "Decision"])
            writer.writerows(self.logs)
        messagebox.showinfo(
            "Export Done",
            "Live transaction logs dropped cleanly to execution path: 'firewall_audit_dump.csv'",
        )

    # ═════════════════════════════════════════════════════════════════════════
    # CHANGE MANAGEMENT TAB
    # ═════════════════════════════════════════════════════════════════════════
    def init_change_view(self):
        view = ctk.CTkFrame(self.container, fg_color="transparent")
        self.views["Change Mgmt"] = view
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)

        form = ctk.CTkFrame(view)
        form.grid(row=0, column=0, pady=5)


        self.ent_cr_desc = ctk.CTkEntry(form, placeholder_text="CR Modification Scope Context", width=300)
        self.ent_cr_desc.grid(row=0, column=0, padx=10, pady=10)

        self.sel_cr_impact = ctk.CTkOptionMenu(form, values=["Low", "Medium", "High"], width=100)
        self.sel_cr_impact.grid(row=0, column=1, padx=10, pady=10)

        btn_cr = ctk.CTkButton(form, text="Submit CR", command=self.add_change_request)
        btn_cr.grid(row=0, column=2, padx=10, pady=10)

        self.cr_tree = ttk.Treeview(view, columns=("id", "desc", "impact", "status"), show="headings")
        for col in ("id", "desc", "impact", "status"):
            self.cr_tree.heading(col, text=col.upper())
            self.cr_tree.column(col, anchor="center")
        self.cr_tree.grid(row=1, column=0, sticky="nsew", padx=5, pady=5)

        self.update_cr_table()

    def add_change_request(self):
        desc = self.ent_cr_desc.get().strip()
        impact = self.sel_cr_impact.get()
        if not desc:
            return

        self.change_requests.append(
            {
                "id": f"CR-{random.randint(102, 999)}",
                "desc": desc,
                "impact": impact,
                "status": "Pending",
            }
        )
        self.update_cr_table()
        self.ent_cr_desc.delete(0, "end")

    def update_cr_table(self):
        self.cr_tree.delete(*self.cr_tree.get_children())
        for cr in self.change_requests:
            self.cr_tree.insert("", "end", values=(cr["id"], cr["desc"], cr["impact"], cr["status"]))

    # ═════════════════════════════════════════════════════════════════════════
    # METRICS GRAPHICS TAB
    # ═════════════════════════════════════════════════════════════════════════
    def init_metrics_view(self):
        view = ctk.CTkFrame(self.container, fg_color="transparent")
        self.views["Metrics Metrics"] = view

        lbl_m = ctk.CTkLabel(
            view,
            text="Data Analytics Distribution Charts",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        lbl_m.pack(anchor="w", pady=10)

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4), facecolor="#2B2B2B")

        ax1.set_facecolor("#2B2B2B")
        ax1.bar(["Allow", "Deny"], [91.6, 7.0], color=["#1D9E75", "#E24B4A"])
        ax1.tick_params(colors="white")
        ax1.set_title("Traffic Decisions %", color="white")

        ax2.set_facecolor("#2B2B2B")
        categories = ["Ingress", "Egress", "VPN", "DMZ"]
        hits = [94, 87, 96, 74]
        ax2.barh(categories, hits, color="#378ADD")
        ax2.tick_params(colors="white")
        ax2.set_title("Rule Cover Compliance Rate", color="white")

        plt.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=view)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True, pady=10)


if __name__ == "__main__":
    app = FirewallApp()
    app.mainloop()

