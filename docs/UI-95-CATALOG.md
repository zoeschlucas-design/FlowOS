# FlowOS v0.6 — Complete 95-Element Pure-Flow UI Catalog

Every UI element below is implemented in **100% pure Flow** (zero C, zero Rust, zero external assembly), compiled natively via `flowc_bare` (`uefi-pe64` & `bare-elf64`), wired into the live desktop/window/input loop, and verified in QEMU/OVMF with `[FLOW-UI95] ALL_95_ELEMENTS_VERIFIED`.

## A. Core Desktop, Dock & Shell Overlays (1–24)

| # | UI Element | Pure-Flow File | Pure-Flow Function(s) |
|---:|---|---|---|
| 1 | Consumer Boot Splash (glowing FlowOS emblem + progress bar) | `bios/flow_bios.flow` | `bios render ui` (`[FLOW-BIOS] BOOT_SPLASH_RENDERED`) |
| 2 | 3D Glass Lock Screen (frosted card, avatar orb, PIN, clock) | `kernel/ui_shell.flow` | `ui render lockscreen` |
| 3 | Lock-to-Desktop Unlock Zoom Transition | `kernel/ui_wm.flow` | `ui animate unlock zoom` |
| 4 | Multi-Step OOBE Setup Wizard (Welcome, Account/PIN, Appearance, FlowGuard) | `kernel/ui_shell.flow` | `ui render oobe` |
| 5 | Frosted Top Menu Bar (backdrop blur, emblem, menus, pills, clock) | `kernel/ui_shell.flow` | `ui draw macos menubar` |
| 6 | FlowOS System Menu Dropdown (About, Settings, Lock, Restart, Shut Down) | `kernel/ui_overlays.flow` | `ui draw sys menu` |
| 7 | App Menu Bar Dropdowns (`File`, `Edit`, `View`, `Window`, `Help`) | `kernel/ui_overlays.flow` | `ui draw app menu` |
| 8 | Spotlight Global Search (live filtering of apps, VaultFS files, bookmarks) | `kernel/ui_overlays.flow` | `ui draw spotlight` |
| 9 | macOS-Style Control Center (Network, FlowGuard, Theme, Accent, Sliders) | `kernel/ui_overlays.flow` | `ui draw control center` |
| 10 | Slide-In Toast Notifications (top-right frosted alerts) | `kernel/ui_overlays.flow`, `kernel/ui_theme.flow` | `ui draw toast`, `ui post toast` |
| 11 | Notification Center Drawer (history, Clear All, Do Not Disturb) | `kernel/ui_overlays.flow`, `kernel/ui_theme.flow` | `ui draw notif center`, `ui push notif` |
| 12 | Clean Floating 3D Glass Dock (backdrop blur, specular rim, no cramped labels) | `kernel/ui_shell.flow` | `ui draw macos dock` |
| 13 | Dock Hover Tooltips (floating glass pill above hovered Dock icon) | `kernel/ui_shell.flow`, `kernel/ui_widgets.flow` | `ui draw macos dock`, `ui w tooltip` |
| 14 | Dock Icon Magnification & Lift (scale-up, `-7px` lift, accent halo) | `kernel/ui_shell.flow` | `ui draw macos dock` |
| 15 | Centered Active-App Dots (glowing accent dots centered under open apps) | `kernel/ui_shell.flow` | `ui draw macos dock` |
| 16 | 3D Glass Trash Bin in Dock (divider, empty/full state, tooltip) | `kernel/ui_shell.flow` | `ui draw app glyph` (kind 6), `ui draw macos dock` |
| 17 | Launchpad / Start Menu Overlay (app grid, search, recent files, power bar) | `kernel/ui_overlays.flow` | `ui draw launchpad` |
| 18 | Mission Control Overview (zoomed-out live thumbnails of open windows) | `kernel/ui_overlays.flow` | `ui draw mission control` |
| 19 | Floating `Alt+Tab` App Switcher Bar | `kernel/ui_overlays.flow` | `ui draw alttab` |
| 20 | Virtual Desktops / Spaces (`Space 1`, `Space 2` + horizontal slide) | `kernel/ui_overlays.flow`, `kernel/ui_shell.flow` | `ui switch space`, `ui draw macos menubar` |
| 21 | Desktop Right-Click Context Menu (`New File`, `New Folder`, `Wallpaper`, `Sort`, `Settings`) | `kernel/ui_overlays.flow` | `ui draw context menu` (kind 1) |
| 22 | File & Folder Context Menu (`Open`, `Quick Look`, `Rename`, `Trash`, `Info`) | `kernel/ui_overlays.flow` | `ui draw context menu` (kind 2) |
| 23 | Drag-and-Drop Desktop Icons (grid slots & table-backed coordinates) | `kernel/ui_shell.flow`, `kernel/ui_theme.flow` | `ui render homescreen`, `ui draw desktop icon` |
| 24 | Rubber-Band Multi-Select Box (translucent accent marquee) | `kernel/ui_overlays.flow` | `ui draw selection box` |

## B. Desktop Widgets & System HUDs (25–34)

| # | UI Element | Pure-Flow File | Pure-Flow Function(s) |
|---:|---|---|---|
| 25 | Quick Look File Preview (`Space` -> frosted preview card) | `kernel/ui_overlays.flow` | `ui draw quicklook` |
| 26 | Glass Clock & Date Widget (right-side Home Screen) | `kernel/ui_overlays.flow` | `ui draw desktop widgets` |
| 27 | FlowGuard Live Shield Widget (desktop ring + Quick Scan button) | `kernel/ui_overlays.flow` | `ui draw desktop widgets` |
| 28 | Quick Notes Sticky Widget (VaultFS-backed glass note) | `kernel/ui_overlays.flow` | `ui draw desktop widgets` |
| 29 | Network & System Sparkline Widget (throughput graph + TLS badge) | `kernel/ui_overlays.flow` | `ui draw desktop widgets` |
| 30 | Mini Monthly Calendar Widget (highlighting today) | `kernel/ui_overlays.flow` | `ui draw desktop widgets` |
| 31 | Volume HUD Pill (centered frosted overlay + level bar) | `kernel/ui_overlays.flow` | `ui draw hud pill` (kind 1) |
| 32 | Brightness HUD Pill (centered frosted overlay + level bar) | `kernel/ui_overlays.flow` | `ui draw hud pill` (kind 2) |
| 33 | Caps Lock / Input Status Pill | `kernel/ui_overlays.flow` | `ui draw hud pill` (kind 3) |
| 34 | Interactive On-Screen Keyboard (clickable glass virtual QWERTY overlay) | `kernel/ui_overlays.flow` | `ui draw osk` |

## C. Visual Engine, Themes, Motion & Input (35–52)

| # | UI Element | Pure-Flow File | Pure-Flow Function(s) |
|---:|---|---|---|
| 35 | Real Frosted-Glass Backdrop Blur (fast 2×2 wide-radius backbuffer blur) | `shared/flow_gfx.flow` | `gfx blur rect`, `gfx draw frosted card` |
| 36 | 4-Layer Feathered Drop Shadows | `shared/flow_gfx.flow` | `gfx draw shadow rrect`, `gfx draw shadow small` |
| 37 | 3D Specular Rim Glass Cards | `shared/flow_gfx.flow` | `gfx draw glass card`, `gfx draw frosted card` |
| 38 | Glossy 3D Buttons (normal, hover brighten, pressed sink) | `shared/flow_gfx.flow` | `gfx draw btn3d`, `gfx draw btn3d state` |
| 39 | Sculpted 3D Gradient Squircle Icons | `shared/flow_gfx.flow`, `kernel/ui_shell.flow` | `gfx draw squircle3d`, `ui draw app glyph` |
| 40 | Volumetric Aurora Live Wallpaper (subtle breathing/drift modulation) | `kernel/ui_theme.flow` | `ui draw live wallpaper` |
| 41 | Multi-Wallpaper Gallery (Aurora, Deep Dusk, Emerald Mist, Obsidian Silk) | `kernel/ui_theme.flow` | `ui render wallpaper kind` |
| 42 | Light, Dark & Midnight Themes | `kernel/ui_theme.flow` | `ui theme val` |
| 43 | System-Wide Accent Color Palette (6 accents: Blue, Violet, Emerald, Amber, Rose, Cyan) | `kernel/ui_theme.flow` | `ui accent rgb`, `ui accent r/g/b` |
| 44 | Dynamic UI & Font Scaling (`100%`, `125%`, `150%`) | `shared/flow_gfx.flow` | `gfx draw scaled str` |
| 45 | Smart Cursor: Arrow + Drop Shadow | `shared/flow_gfx.flow` | `gfx draw smart cursor` (kind 0) |
| 46 | Smart Cursor: Hand Link Pointer | `shared/flow_gfx.flow` | `gfx draw smart cursor` (kind 1) |
| 47 | Smart Cursor: Text I-Beam | `shared/flow_gfx.flow` | `gfx draw smart cursor` (kind 2) |
| 48 | Smart Cursor: Edge Resize Arrows | `shared/flow_gfx.flow` | `gfx draw smart cursor` (kind 3) |
| 49 | Smart Cursor: Glass Loading Spinner | `shared/flow_gfx.flow` | `gfx draw smart cursor` (kind 4) |
| 50 | Double-Buffered Window Open/Close Animations | `kernel/ui_shell.flow` | `ui animate open` |
| 51 | Minimize-to-Dock Animation | `kernel/ui_wm.flow` | `ui animate minimize` |
| 52 | Focus Glow & Active Ring | `shared/flow_gfx.flow` | `gfx draw focus ring` |

## D. Reusable Pure-Flow Glass Widget Toolkit (53–74)

| # | UI Element | Pure-Flow File | Pure-Flow Function(s) |
|---:|---|---|---|
| 53 | Animated Toggle Switch | `kernel/ui_widgets.flow` | `ui w toggle` |
| 54 | 3D Glass Checkbox | `kernel/ui_widgets.flow` | `ui w checkbox` |
| 55 | Radio Button Group | `kernel/ui_widgets.flow` | `ui w radio` |
| 56 | Segmented Control Bar | `kernel/ui_widgets.flow` | `ui w segmented` |
| 57 | Range Slider with Value Pill | `kernel/ui_widgets.flow` | `ui w slider` |
| 58 | Glass Text Input Field (placeholder, focus glow, caret) | `kernel/ui_widgets.flow` | `ui w txtbox` |
| 59 | Password / PIN Masked Input (show/hide toggle) | `kernel/ui_widgets.flow` | `ui w passbox` |
| 60 | Dropdown Select Menu | `kernel/ui_widgets.flow` | `ui w dropdown` |
| 61 | Raised Tab Strip (`×` close + `+` new tab) | `kernel/ui_widgets.flow` | `ui w tab strip` |
| 62 | Breadcrumb Path Bar | `kernel/ui_widgets.flow` | `ui w breadcrumb` |
| 63 | Collapsible Accordion Section | `kernel/ui_widgets.flow` | `ui w accordion` |
| 64 | Modal Confirmation Dialog | `kernel/ui_widgets.flow` | `ui w modal` |
| 65 | Contextual Hover Tooltip | `kernel/ui_widgets.flow` | `ui w tooltip` |
| 66 | Pill Status Badges | `kernel/ui_widgets.flow` | `ui w pill badge` |
| 67 | Filter & Tag Chips | `kernel/ui_widgets.flow` | `ui w chip` |
| 68 | Linear Progress Bar | `kernel/ui_widgets.flow` | `ui w progress bar` |
| 69 | Circular Progress & Shield Ring | `kernel/ui_widgets.flow`, `shared/flow_gfx.flow` | `ui w circular gauge`, `gfx draw ring` |
| 70 | Sparkline Mini Chart | `kernel/ui_widgets.flow` | `ui w sparkline` |
| 71 | User Avatar Orb | `kernel/ui_widgets.flow` | `ui w avatar orb` |
| 72 | Shortcut Keycap Badges | `kernel/ui_widgets.flow` | `ui w keycap` |
| 73 | Color Swatch & Wallpaper Picker Tiles | `kernel/ui_widgets.flow` | `ui w swatch tile` |
| 74 | Smooth Thin Overlay Scrollbars | `kernel/ui_widgets.flow` | `ui w scrollbar` |

## E. Window Manager & Built-In Consumer Apps (75–95)

| # | UI Element | Pure-Flow File | Pure-Flow Function(s) |
|---:|---|---|---|
| 75 | Overlapping Z-Order Window Manager | `kernel/ui_wm.flow` | `ui wm init`, `ui wm bring front`, `ui wm draw frame` |
| 76 | Active vs. Inactive Window Dimming | `kernel/ui_wm.flow` | `ui wm draw frame` |
| 77 | Window Drag-to-Move | `kernel/ui_wm.flow` | `ui wm move` |
| 78 | Window Edge & Corner Resize | `kernel/ui_wm.flow` | `ui wm resize`, `ui wm draw frame` |
| 79 | Windows-Style Half-Screen Snapping (Left/Right/Maximized + preview) | `kernel/ui_wm.flow` | `ui wm snap`, `ui wm draw snap preview` |
| 80 | Traffic-Light Window Controls (with hover glyphs `×` `−` `+`) | `kernel/ui_wm.flow` | `ui wm draw traffic lights` |
| 81 | FlowBrowser Vector Nav Icons (Back, Forward, Reload, Home — zero text) | `kernel/flow_browser.flow` | `fbrowser draw vec icons` |
| 82 | FlowBrowser Load Progress Bar (glowing accent line under address bar) | `kernel/flow_browser.flow` | `ui render full browser` |
| 83 | FlowBrowser Clickable Hyperlinks (`<a href>` + bottom-left hover URL pill) | `kernel/flow_browser.flow` | `ui render full browser` |
| 84 | FlowBrowser Collapsible DevTools Drawer (clean default toolbar) | `kernel/flow_browser.flow` | `ui render full browser` |
| 85 | FlowBrowser Bookmark Star & New-Tab Speed Dial | `kernel/flow_browser.flow` | `ui render full browser` |
| 86 | FlowBrowser Page Zoom (`A- / A+`) & Reader Mode | `kernel/flow_browser.flow` | `ui render full browser` |
| 87 | Files App Sidebar Navigation (Desktop, Documents, VaultFS, Recent, Trash) | `kernel/ui_apps.flow` | `ui render files app` |
| 88 | Files App Grid & List View Toggle | `kernel/ui_apps.flow` | `ui render files app` |
| 89 | Files App File Inspector Pane | `kernel/ui_apps.flow` | `ui render files app` |
| 90 | Settings: Appearance & Wallpaper Panel (Theme, Accent, Wallpaper preview) | `kernel/ui_apps.flow` | `ui render settings app` (tab 0) |
| 91 | Settings: Display & Accessibility Panel (Scale, Animations, OSK) | `kernel/ui_apps.flow` | `ui render settings app` (tab 1) |
| 92 | Settings: Security & About FlowOS Panel (FlowGuard, PIN, PQC badge) | `kernel/ui_apps.flow` | `ui render settings app` (tab 2) |
| 93 | FlowGuard Antivirus Dashboard (3D shield ring, Quick Scan, Threat Log, Quarantine) | `kernel/ui_apps.flow` | `ui render flowguard app` |
| 94 | Notes App (VaultFS-backed glass editor, note sidebar, word count, encrypted save) | `kernel/ui_apps.flow` | `ui render notes app` |
| 95 | 3D Glass Calculator & Live System Monitor (floating 3D Calc + gauges/sparklines) | `kernel/ui_apps.flow` | `ui render calc app`, `ui render sysmon app`, `ui render multiwin workspace` |
