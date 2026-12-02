# Graphs

See has three graph views. Each one is a pane kind, so it can sit next to the listing or pseudocode and follow the cursor.

| Pane | Shortcut | Shows |
|---|---|---|
| Graph | ⌘3, or Space in the listing | The control-flow graph of the current function |
| Call Graph | ⌘5, Navigate → Show Call Graph (⇧⌘G) | Callers on the left, callees on the right |
| Proximity | ⌘6, Navigate → Show Proximity Browser (⌥⇧⌘P) | Everything that references the selection and everything it references |

All three use the same canvas. Scroll or drag to pan. Pinch, or ⌘/⌃ + scroll, to zoom around the pointer.

Big graphs stay responsive. The canvas builds only the nodes and edges near the visible area, and panning moves what is already built. When you zoom out below about 45% with more than 120 nodes in view, nodes are drawn as plain boxes without text. Clicking a box still selects it, and double-clicking still opens it. Zoom in to read text and to use context menus.

## Keyboard

- **Space** in the listing switches the pane to the graph. In the graph, Space switches back to the listing.
- **M** in a graph pane shows or hides the overview minimap. **View → Show Graph Overview** does the same for every graph pane. Click or drag in the minimap to move the view.
- **Esc** in the CFG clears the path highlight and the block selection.

## Control-flow graph

### Edges

| Colour | Meaning |
|---|---|
| Green | Branch taken |
| Red | Fall-through |
| Blue | Unconditional |
| Orange, dashed, labelled "loop" | Loop back-edge |

A back-edge is an edge that closes a cycle in a depth-first walk from the entry. The layout leaves these edges out when it assigns layers, so loops always point upwards.

### Selecting blocks

- Click a block to move the cursor there. Double-click it to open the listing.
- ⌘-click or ⇧-click blocks to select several. A bar at the top shows how many are selected and has a **Group…** button.

### Groups

Grouping works like IDA's node groups.

1. Select blocks and choose **Group…**, or right-click a block and choose **Group Block…**.
2. Give the group a title.

The blocks collapse into one titled node, with edges into and out of the group merged.

- Double-click a collapsed group, or choose **Expand Group**, to show its blocks again. An expanded group is drawn as a titled, tinted frame around its blocks.
- Right-click a group to **Collapse Group**, **Rename Group…** or **Ungroup**.
- A block belongs to at most one group. Grouping a block that is already in a group moves it to the new group.

### Colour tags

Right-click a block and use **Color** to tag it red, orange, yellow, green, blue, purple or gray. With several blocks selected, the tag applies to all of them. **None** removes the tag.

### Undo and saving

Groups and colour tags go through the program's undo stack (⌘Z), the same stack as renames and comments. They are saved in the project, including `.seeproj` files, and the undo history keeps them after the project is reopened.

They are stored per function, in the project's `meta` table under the key `graph_annotations`, as JSON. The JSON is keyed by function address.

### Path highlighting

Right-click a block and choose **Highlight Paths From Here** or **Highlight Paths To Here**. Edges on those paths are drawn thicker and every other edge is dimmed. **Clear Path Highlight**, the ✕ in the top bar or Esc turns the highlight off.

## Proximity browser

The proximity browser is IDA's proximity view. It is centred on any address:

- for an instruction, it is centred on the function that contains it;
- for a global, a string or a data address, it is centred on that address.

Referrers are drawn to the left and referents to the right. Code references (calls, jumps) and data references (read, write, address-of, pointer) are both shown. Data edges are dashed and labelled with their kind. Strings show their text under the name.

- **Expand:** the chevrons on a node's sides expand its referrers (left) or referents (right). Click an expanded chevron to collapse that side again. Collapsing removes nodes that were only reached through that side.
- **Caps:** an expansion adds at most 40 nodes. When more exist, the chevron turns orange. Click it again to show more.
- **Context menu:** Expand/Collapse Referrers or References, Recentre Here, Go to, Remove from Graph.
- **Click and double-click:** a click navigates the other panes. A double-click recentres the browser.
- **Follow Cursor:** when on, the browser follows the cursor. Pin it to keep a graph while you navigate.
- **Depth:** sets how many levels each way are built from the centre.

### Paths between two nodes

There are two ways to find a path:

- Type an address or symbol in **Path to…** and press Return.
- Right-click a node and choose **Find Path From Here**, then right-click another node and choose **Find Path To Here**.

See finds the shortest reference chain in either direction. It uses the same breadth-first search as the `call_path` tool, but follows every reference kind, not only calls. The path's nodes and edges are added to the graph and highlighted in yellow. The search stops after 10 steps.

## Export

**File → Export Graph…** (⌥⇧⌘E) exports the graph in the focused graph pane. If the focused pane is not a graph, it exports the first graph pane on screen. Choose the format in the save panel:

| Format | Contents |
|---|---|
| DOT (`.gv`) | Graphviz. Nodes carry their text, fill colours and shapes. Edges carry the kinds above. |
| GML (`.gml`) | Graph Modelling Language: nodes with `label`, `kind`, `address` and `graphics.fill`, and labelled edges |
| JSON | `{name, nodes:[{id,label,kind,address,color}], edges:[{from,to,kind}]}` |
| SVG / PDF | An image of the graph as laid out, including groups, colour tags and the current path highlight |

The CFG export follows the view: collapsed groups are single nodes (`kind = group`, drawn as `box3d` in DOT), and back-edges have kind `back`.

### `graph_export` tool

The CLI, MCP and scripts can export the same graphs without the app:

```bash
see call graph_export '{"binary_id":"b1","kind":"cfg","root":"main","format":"dot"}'
```

| Argument | Meaning |
|---|---|
| `kind` | `cfg`, `call_graph` or `proximity` |
| `root` | A function (`cfg`, `call_graph`) or any address or symbol (`proximity`) |
| `depth` | Levels around the root (1–6, default 1) |
| `format` | `dot` (default), `gml` or `json` |
| `direction` | `call_graph` only: `both` (default), `callers` or `callees` |
| `to` | `proximity` only: also find and add the shortest reference path from `root` to this address |
| `include_code` | `cfg` only: put each block's disassembly in its label (default true) |
| `max_nodes` | `call_graph` node cap (default 500) |
| `output_path` | Write the file and return only counts |

The result has `nodes`, `edges`, `truncated`, and the graph `text`, or `output_path` if a file was written. For `kind: "proximity"` with `to`, it also has the `path`. The CFG export includes the groups and colour tags saved in the project.

## Code map

| File | Contents |
|---|---|
| `Sources/SeeTools/Graphs.swift` | `CFGAnalysis` (back-edges, reachability, collapsing), `GraphSearch`, `ProximityGraph`, `ExportGraph` (DOT/GML/JSON) and `GraphExporter` |
| `Sources/SeeTools/GraphAnnotations.swift` | `BlockGroup`, `BlockColor`, `FunctionGraphAnnotations` and `GraphAnnotationStore` (the `graph` undo domain and persistence) |
| `Sources/SeeTools/Tools+Graph.swift` | The `graph_export` tool |
| `Sources/SeeUI/GraphView.swift` | CFG layout and view |
| `Sources/SeeUI/ProximityView.swift` | Proximity layout and view |
| `Sources/SeeUI/GraphScene.swift` | The drawn scene, with SVG and PDF output |
| `Sources/SeeUI/GraphExport.swift` | File → Export Graph… |
| `Sources/SeeUI/ZoomableCanvas.swift` | Shared pan/zoom canvas and the overview minimap |
