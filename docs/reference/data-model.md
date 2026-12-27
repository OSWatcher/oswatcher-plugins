# Data model

The filesystem (`Branch`, `Commit`, `Tree`, `Blob`) is in the
[data model of neogit](https://github.com/OSWatcher/neogit/blob/next/docs/reference/data-model.md). The extractors attach
their nodes to the `Blob` of a file.

Every node has a unique `hash`, and every relationship a `name`. The same tables, as data, are the `Manifest` nodes of
the graph: `MATCH (m:Manifest) RETURN m.name, m.json`.

`Blob.extracted_<extractor>` is the version of the extractor that processed the file, or its opposite if the file was
unavailable for this version.

## filetype

| Relationship | `name` |
|---|---|
| `(Blob)-[:HAS_MIME_TYPE]->(MimeType)` | `mime` |

| Node | Property | Type | Description |
|---|---|---|---|
| `MimeType` | `mime` | string | `text/plain`, `application/vnd.microsoft.portable-executable`, ... |

## winreg

| Relationship | `name` |
|---|---|
| `(Blob)-[:HAS_WINREG]->(WinRegKey)` | Name of the root key |
| `(WinRegKey)-[:HAS_CHILD]->(WinRegKey)` | Name of the subkey |
| `(WinRegKey)-[:HAS_CHILD]->(WinRegValue)` | Name of the value |

| Node | Property | Type | Description |
|---|---|---|---|
| `WinRegValue` | `type` | string | `REG_SZ`, `REG_DWORD`, ... |
| | `value` | string | The data as text, binary data as hexadecimal. Text is cut after 256 characters, but `hash` covers all of it |

| File, ignoring case (`/WINNT` also works) | Root key |
|---|---|
| `/Windows/System32/config/SAM` | `SAM` |
| `/Windows/System32/config/SECURITY` | `SECURITY` |
| `/Windows/System32/config/SOFTWARE` | `SOFTWARE` |
| `/Windows/System32/config/SYSTEM` | `SYSTEM` |
| `/Windows/System32/config/DEFAULT` | `.Default` |
| `/Boot/BCD`, `/EFI/Microsoft/Boot/BCD` | `BCD00000000` |

## symbols

Windows: `ntoskrnl.exe`, `ntdll.dll`, `kernel32.dll`, `win32kfull.sys`, `win32kbase.sys` and `win32k.sys`, from the PDBs of
the Microsoft symbol server. Linux: the Ubuntu kernels `/boot/vmlinuz-*`, from the debug packages of `ddebs.ubuntu.com`.

| Relationship | `name` |
|---|---|
| `(Blob)-[:HAS_SYMBOL]->(Symbol)` | Name of the symbol |
| `(Blob)-[:HAS_STRUCT]->(Struct)` | Name of the type |
| `(Struct)-[:HAS_FIELD]->(StructField)` | Name of the field, or of the constant of an enum |

| Node | Property | Type | Description |
|---|---|---|---|
| `Symbol` | `address` | string | Decimal, because Neo4j has no unsigned 64 bits integer |
| `Struct` | `size` | integer | In bytes |
| | `kind` | string | `Struct`, `Union` or `Enum` |
| `StructField` | `offset` | integer | In bytes, or the value of the constant |
| | `data_type` | string | JSON, see below |

- Mangled names (`?`, `$`) are skipped on Windows, and names with a leading `__` on Linux.
- Types without fields are skipped.
- The anonymous types of a PDB are named after their content, so that an unchanged type has the same name in every build.

`data_type` holds the complete type as a JSON string:

##### 1. Base Types
Primitive C types like `int`, `unsigned long`, `void`, `char`, etc.

```json
{
  "kind": "Base",
  "name": "unsigned long"
}
```

##### 2. Pointer Types
Pointers to other types (e.g., `void*`, `struct FOO*`).

```json
{
  "kind": "Pointer",
  "subtype": {
    "kind": "Base",
    "name": "void"
  }
}
```

##### 3. Array Types
Fixed-size arrays (e.g., `int[10]`, `char[256]`).

```json
{
  "kind": "Array",
  "count": 10,
  "subtype": {
    "kind": "Base",
    "name": "int"
  }
}
```

##### 4. Bitfield Types
Bitfields within structs (e.g., `unsigned int flags : 3`).

```json
{
  "kind": "Bitfield",
  "bit_length": 3,
  "bit_position": 5,
  "type": {
    "kind": "Base",
    "name": "unsigned int"
  }
}
```

##### 5. Struct/Union/Enum References
References to user-defined types.

```json
{
  "kind": "Struct",
  "name": "_LINKED_LIST"
}
```

**Note:** This references the struct definition but does NOT create a relationship to the corresponding Struct node.

##### 6. Function Types
Function pointer types.

```json
{
  "kind": "Function"
}
```

## syscalls

The x86-64 syscalls of the kernels `/boot/vmlinuz-*`, from the upstream sources of the same version (Linux 3.3 and later).

| Relationship | `name` |
|---|---|
| `(Blob)-[:HAS_SYSCALL]->(Syscall)` | Name of the syscall |

| Node | Property | Type | Description |
|---|---|---|---|
| `Syscall` | `index` | integer | Number of the syscall |
| | `entry_point` | string | Function of the kernel, `sys_newstat` for `stat` |
| | `parameters` | string | JSON list of the C parameters. Absent if `include/linux/syscalls.h` does not declare the function |
