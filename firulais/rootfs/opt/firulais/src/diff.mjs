/**
 * Semantic Snapshot Diff Engine (inspired by vercel-labs/agent-browser).
 * Compares two Firulais accessibility snapshots by semantic element signature rather than
 * volatile eN index numbers so agents receive compact +/-/~ deltas instead of repeating full trees.
 */

function elementSignature(node) {
  return `${node.frameIndex ?? 0}|${node.role || ""}|${node.name || ""}|${node.tagName || ""}`;
}

function formatNodeLine(node) {
  const disabled = node.isDisabled ? " (disabled)" : "";
  const framePrefix = node.frameIndex > 0 ? `iframe[${node.frameIndex}] ` : "";
  return `${framePrefix}${node.role} "${node.name}" [${node.ref}]${disabled}`;
}

/**
 * Computes a compact semantic diff between two snapshots.
 * @param {{ url?: string; title?: string; refs?: Record<string, any> } | null} prev
 * @param {{ url: string; title: string; refs: Record<string, any> }} next
 */
export function computeSnapshotDiff(prev, next) {
  if (!prev) {
    const count = Object.keys(next.refs || {}).length;
    return {
      isInitial: true,
      hasChanges: true,
      urlChanged: true,
      titleChanged: true,
      added: [],
      removed: [],
      changed: [],
      summary: { added: count, removed: 0, changed: 0 },
      diffText: `Initial snapshot (${count} interactive elements)`,
    };
  }

  const urlChanged = prev.url !== next.url;
  const titleChanged = prev.title !== next.title;

  const prevBuckets = new Map();
  for (const node of Object.values(prev.refs || {})) {
    const sig = elementSignature(node);
    const list = prevBuckets.get(sig) || [];
    list.push(node);
    prevBuckets.set(sig, list);
  }

  const nextBuckets = new Map();
  for (const node of Object.values(next.refs || {})) {
    const sig = elementSignature(node);
    const list = nextBuckets.get(sig) || [];
    list.push(node);
    nextBuckets.set(sig, list);
  }

  const added = [];
  const removed = [];
  const changed = [];

  for (const [sig, nextList] of nextBuckets.entries()) {
    const prevList = prevBuckets.get(sig) || [];
    const pairedCount = Math.min(prevList.length, nextList.length);

    for (let i = 0; i < pairedCount; i++) {
      const p = prevList[i];
      const n = nextList[i];
      const disabledChanged = Boolean(p.isDisabled) !== Boolean(n.isDisabled);
      const digestChanged = p.domDigest && n.domDigest && p.domDigest !== n.domDigest && p.ref === n.ref;
      if (disabledChanged || digestChanged) {
        changed.push({
          ref: n.ref,
          role: n.role,
          name: n.name,
          isDisabled: Boolean(n.isDisabled),
          wasDisabled: Boolean(p.isDisabled),
          frameIndex: n.frameIndex ?? 0,
        });
      }
    }

    for (let i = pairedCount; i < nextList.length; i++) {
      const n = nextList[i];
      added.push({
        ref: n.ref,
        role: n.role,
        name: n.name,
        isDisabled: Boolean(n.isDisabled),
        frameIndex: n.frameIndex ?? 0,
      });
    }
  }

  for (const [sig, prevList] of prevBuckets.entries()) {
    const nextList = nextBuckets.get(sig) || [];
    for (let i = nextList.length; i < prevList.length; i++) {
      const p = prevList[i];
      removed.push({
        role: p.role,
        name: p.name,
        frameIndex: p.frameIndex ?? 0,
      });
    }
  }

  const lines = [];
  if (urlChanged) {
    lines.push(`URL: ${prev.url || "(none)"} -> ${next.url}`);
  }
  if (titleChanged) {
    lines.push(`TITLE: ${prev.title || "(none)"} -> ${next.title}`);
  }
  for (const n of added.slice(0, 40)) {
    lines.push(`+ ${formatNodeLine(n)}`);
  }
  if (added.length > 40) {
    lines.push(`+ ... (${added.length - 40} more added)`);
  }
  for (const n of changed.slice(0, 30)) {
    const state = n.isDisabled !== n.wasDisabled ? (n.isDisabled ? " [now disabled]" : " [now enabled]") : " [updated]";
    lines.push(`~ ${formatNodeLine(n)}${state}`);
  }
  for (const n of removed.slice(0, 30)) {
    const framePrefix = n.frameIndex > 0 ? `iframe[${n.frameIndex}] ` : "";
    lines.push(`- ${framePrefix}${n.role} "${n.name}"`);
  }
  if (removed.length > 30) {
    lines.push(`- ... (${removed.length - 30} more removed)`);
  }

  const hasChanges = urlChanged || titleChanged || added.length > 0 || removed.length > 0 || changed.length > 0;

  return {
    isInitial: false,
    hasChanges,
    urlChanged,
    titleChanged,
    added,
    removed,
    changed,
    summary: {
      added: added.length,
      removed: removed.length,
      changed: changed.length,
    },
    diffText: hasChanges ? lines.join("\n") : "(no visible DOM changes)",
  };
}
