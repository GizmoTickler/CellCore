/**
 * The shared component set. Pages import from here; the pieces live in ./ui/*.
 * What to use where: docs/DESIGN.md.
 */
export { APP_VERSION, BrandLogo, BrandMark } from "./brand";
export { Card, CardHeader, Cols, Fact, Facts, Fig, Group, KV, KVGrid, PageHeader, SaveBar, StatTile } from "./ui/layout";
export { Button, Checkbox, Chip, CopyButton, Field, Input, Kbd, ScrollRow, SegmentedTabs, Select, Switch, Tabs, Textarea, TypedConfirm } from "./ui/controls";
export { Badge, Callout, EmptyState, LiveDot, LoadError, Meter, QueryBoundary, QueryErrors, Skeleton, StateWord, Tag, type BadgeVariant } from "./ui/status";
export { Menu, Modal, RowActions, Sheet, Term, ToastViewport, type MenuItem, type RowAction } from "./ui/overlay";
export { DataTable, Sparkline, type Column } from "./ui/data";
export { Figure, PortBar, Readout, Scale, SignalBars, signalQuality, type SignalQuality } from "./ui/signal";
export { toTone, type Tone } from "./ui/tone";
