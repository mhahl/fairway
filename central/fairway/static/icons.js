/**
 * Fairway Web Console — Tree-shaken Lucide icon hydration (zero CDN).
 * Hydrates [data-lucide] placeholders once on mount and per swapped subtree on HTMX updates.
 */

import {
  createElement,
  Activity,
  ArrowLeft,
  ArrowRight,
  Ban,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Cloud,
  Copy,
  Download,
  Ellipsis,
  ExternalLink,
  Eye,
  Filter,
  Layers,
  LogOut,
  Menu,
  Moon,
  Package,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shield,
  SlidersHorizontal,
  SquarePen,
  Sun,
  Terminal,
  Trash2,
  TriangleAlert,
  Upload,
  X,
} from 'lucide';

const ICONS = {
  shield: Shield,
  activity: Activity,
  alert: TriangleAlert,
  terminal: Terminal,
  ban: Ban,
  layers: Layers,
  sliders: SlidersHorizontal,
  server: Server,
  settings: Settings,
  search: Search,
  sun: Sun,
  moon: Moon,
  menu: Menu,
  refresh: RefreshCw,
  plus: Plus,
  copy: Copy,
  trash: Trash2,
  x: X,
  check: Check,
  logout: LogOut,
  cloud: Cloud,
  download: Download,
  upload: Upload,
  'chevron-left': ChevronLeft,
  'chevron-right': ChevronRight,
  external: ExternalLink,
  edit: SquarePen,
  package: Package,
  'panel-left-close': PanelLeftClose,
  'panel-left-open': PanelLeftOpen,
  'more-horizontal': Ellipsis,
  'chevron-down': ChevronDown,
  filter: Filter,
  eye: Eye,
  'arrow-left': ArrowLeft,
  'arrow-right': ArrowRight,
};

function render(root) {
  const scope = root && typeof root.querySelectorAll === 'function' ? root : document;
  const nodes = scope.querySelectorAll('[data-lucide]');
  for (let i = 0; i < nodes.length; i++) {
    const el = nodes[i];
    const name = el.getAttribute('data-lucide');
    const iconNode = ICONS[name];
    if (!iconNode) continue;

    const attrs = {
      'aria-hidden': 'true',
      focusable: 'false',
      'stroke-width': '1.5',
    };
    const cls = el.getAttribute('class');
    if (cls) attrs.class = cls;

    const svg = createElement(iconNode, attrs);
    el.replaceWith(svg);
  }
}

window.FairwayIcons = { render };
