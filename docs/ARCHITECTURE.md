# Two laboratories, one presentation

The presentation gateway chooses a lab; it never joins their networks. Camera IPs, credentials, VM disks and footage remain local. The three frozen traffic trees and the authentication model have different inputs and roles.

```mermaid
flowchart LR
  subgraph Physical[Physical-camera profile]
    N[Normal viewer VM] --> R[OpenWrt VM: route / audit / nftables]
    T[Trial viewer VM] --> R
    R --> C[Authenticated RTSP camera]
    R --> H[Host: audit extraction and 9-feature episodes]
    H --> M[OpenWrt native C: authentication LR]
    M --> E[Fresh qualified model event]
    E --> O[Operator review]
    O --> B[TTL block: trial source / camera / TCP 554]
    B --> R
    C --> V[Two independent VM-routed video receivers]
  end
  subgraph Virtual[Separate disposable virtual KIT]
    K[Router / camera fixture / doctor / vendor VMs] --> X[Live capture and 3 frozen traffic trees]
    S[Saved feature rows] --> Y[Explicit replay]
    K --> P[Independent WBS16 profile policy]
  end
  V --> G[Loopback gateway 8883]
  E --> G
  X --> G
  Y --> G
  P --> G
  G --> D[Original paper-style 8-slide deck / live monitor / guides]
```

The host aggregates authentication episodes; the router runs the trained C inference and enforces the firewall. This is not an all-in-router implementation. Video comes from the camera through the owned viewer VM paths. Other clients on the same Wi-Fi do not automatically traverse this firewall.

```mermaid
flowchart TD
  A[Explicit trial ID / password request] --> Q{Active trial IP block?}
  Q -- Yes --> Z[Kernel denial; record drop evidence; no video]
  Q -- No --> C{Camera validates credentials?}
  C -- No --> F[Rejected authentication; trial remains black]
  C -- Yes --> V[Permit this trial session and receive real video]
  F --> L[OpenWrt authentication audit]
  V --> L
  L --> H[Host closes episode after 10 seconds idle]
  H --> M[Native C learned authentication score]
  M --> E{Fresh, lab-qualified, in-scope alert?}
  E -- No --> K[Keep evidence; no model response candidate]
  E -- Yes --> O{Operator approves?}
  O -- No --> K
  O -- Yes --> B[Bounded TTL trial-source block and revoke session]
  B --> R[Verify actual router state; normal frames continue]
  R --> U[Release / TTL expiry; correct reauthentication restores trial]
```

For the post-authentication demonstration, generate failures first, wait for their completed model episode, then authenticate correctly before approving the retained alert. A failed new login does not revoke an existing separately authenticated RTSP session. For a repeatable initial black screen, use the operator-only End trial viewing session control; it revokes viewing authorization while preserving normal video, audit history and firewall state. Count-rule warnings, raw flow labels, profile violations and learned authentication alerts are displayed separately.
