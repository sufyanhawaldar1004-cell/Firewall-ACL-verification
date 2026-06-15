# 🛡️ NetACL Verify: Firewall ACL Verification Platform

NetACL Verify is a modern desktop security utility built with Python and `customtkinter`. It provides network engineers and security auditors with an interactive dashboard to review firewall Access Control Lists (ACLs), catch structural rule risks (like shadowed or redundant logic), simulate layer-4 packet routing, and track operational change requests.

---

## 🚀 Key Features

* **Real-Time Risk Diagnostics:** Dynamically parses and reviews security policies to automatically flag **Shadowed**, **Conflicting**, and **Redundant** rule combinations using underlying CIDR math.
* **Layer-4 Packet Tracing:** A built-in simulator that tracks a packet (`Src IP` ➔ `Dst IP` : `Port` over `Protocol`) down the priority-sorted policy matrix to show exactly which ACL catches the traffic or if it hits the default drop.
* **Log Analyzer & Auditing:** Displays and simulates live infrastructure traffic with a quick one-click mechanism to dump clean, structured audit logs (`firewall_audit_dump.csv`) to your local file system.
* **Change Management Tracking:** Features an administrative pipeline to submit, track, and review incoming infrastructure modification scopes (CRs).
* **Data Analytics Graphics:** Integrates a native Matplotlib dashboard widget to visualize traffic flow percentages and rule compliance metrics seamlessly within the dark-themed UI.

---

## 🛠️ Architecture & Under-the-Hood Logic

The platform bridges enterprise security rules with lightweight client-side execution:
* **Network Math Safety:** Uses Python's native `ipaddress` library to calculate intersectional network subnets safely without risk of boundary errors or evaluation panics.
* **Hybrid Layout Construction:** Leverages `customtkinter` for modern, responsive dark-themed wrappers while maintaining standard `tkinter.ttk` treeviews for rapid, high-density matrix renderings.
* **Priority Enforcement Engine:** Sorts and evaluates custom inputs by explicit priority metrics (`prio`), matching real-world stateful edge behavior.

---

## 📋 Installation & Prerequisites

### Prerequisites
* Python 3.8 or higher

### 1. Clone the Repository
```bash
git clone [https://github.com/YOUR_USERNAME/YOUR_REPOSITORY_NAME.git](https://github.com/YOUR_USERNAME/YOUR_REPOSITORY_NAME.git)
cd YOUR_REPOSITORY_NAME
