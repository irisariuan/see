# Function tags

Function tags are short labels that you attach to functions, such as `crypto`, `network`,
`parser`, `todo` or `reviewed`. Use them to group functions while you work, filter the Functions
list, and share that grouping with agents and scripts.

- **Normalised.** Tags are trimmed and lower-cased, and spaces become dashes. "Needs Review"
  becomes `needs-review`. A function's tags are kept sorted and without duplicates.
- **Attached to function starts.** Tagging an address inside a function tags the function that
  contains it.
- **Undoable.** Each change is one edit on the program's undo stack (⌘Z, or the `undo` tool),
  shared with attached agents. A rename across many functions is also one edit.
- **Persisted.** Tags are saved in the project database (meta key `function_tags`) and in
  `.seeproj` files, as JSON: `{"0x100003f20": ["crypto", "todo"]}`.

## In the app

- **Edit**: right-click a function in the navigator and choose **Function Tags…**. You can also
  use **Add Tags…** / **Edit…** in the inspector's Function Tags section. In the editor, type
  tags separated by commas or spaces. Click a chip to remove it, or click a suggestion to add a
  tag that is already used elsewhere.
- **Filter**: in the Functions list, type `tag:crypto` in the search field. Use several
  `tag:` words to require all of them (`tag:crypto tag:todo`). You can mix them with text:
  `tag:network send` finds tagged functions whose name contains "send". A tag word can use
  wildcards: `*` matches any run of characters and `?` one character, so `tag:crypto*` is a
  prefix match (`crypto`, `crypto-aes`) and `tag:*-todo` matches every tag ending in `-todo`.
  `list_functions_by_tag` accepts the same patterns in `tags` and `any`.
- Function rows show their tags as `#tag` after the name, and plain search also matches those
  `#tag` words.

## Tools

| Tool | What it does |
| --- | --- |
| `tag_function` | `address` and/or `functions[]`, `tags`, and `mode`: `add` (default), `remove` or `set`. All the functions change in one undoable edit. |
| `list_function_tags` | Every tag in use with its function count. With `address`, the tags of that function. |
| `list_functions_by_tag` | Functions that carry all of `tags` and, if `any` is given, at least one of `any`. Paginated. |
| `rename_function_tag` | `old` → `new` on every function. If `new` already exists, the two tags merge. |

```bash
see call tag_function '{"binary_id":"…","functions":["main","_parse_args"],"tags":["entry","todo"]}'
```

## CLI

```bash
see tags /bin/ls --function main --add entry,todo
```

```bash
see tags /bin/ls --find todo
```

```bash
see tags /bin/ls --rename todo=reviewed
```

```bash
see tags /bin/ls
```

`--set ""` clears a function's tags. With no options, `see tags` lists every tag and its count.
Changes are saved in the project, as other CLI edits are.

## Limitations

- Tags apply to functions only. For any address, use bookmarks, which have their own tags.
- A tag cannot contain spaces or commas: spaces become dashes, and commas split tags.
- If a function is undefined, its tags are kept under its address. They come back when the
  function is defined again at the same address. `list_functions_by_tag` skips addresses that
  are no longer functions.
