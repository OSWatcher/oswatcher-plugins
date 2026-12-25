# Data Model Reference

This document describes the complete Neo4j data model used by OSWatcher Plugins, including the base model from neogit and all plugin-specific extensions.

## Overview

```mermaid
graph TD
    subgraph "Base Model (neogit)"
        Commit --> |OWNS_FILESYSTEM| Tree
        Commit --> |HAS_PREVIOUS| Commit
        Commit --> |HAS_PLUGIN_RUN| PluginRun
        Tree --> |HAS_CHILD_TREE| Tree
        Tree --> |HAS_CHILD_BLOB| Blob
    end

    subgraph "FileTypePlugin"
        Blob --> |HAS_MIME_TYPE| MimeType
    end

    subgraph "WinRegistryPlugin"
        Blob --> |HAS_WINREG| WinRegKey
        WinRegKey --> |HAS_CHILD| WinRegKey
        WinRegKey --> |HAS_CHILD| WinRegValue
    end

    subgraph "SymbolsPlugin"
        Blob --> |HAS_SYMBOL| Symbol
        Blob --> |HAS_STRUCT| Struct
        Struct --> |HAS_FIELD| StructField
    end
```

---

## Base Model (neogit)

The base data model is provided by the [neogit](https://github.com/OSWatcher/neogit) library and represents a versioned filesystem stored in Neo4j.

### Commit

Represents a point-in-time snapshot of the filesystem.

| Property | Type | Description |
|----------|------|-------------|
| `hash` | string | Unique identifier (content hash) |
| `sha1sum` | string | SHA1 checksum |
| `name` | string | Commit name/label |
| `date` | datetime | Commit timestamp |
| `description` | string | Optional description |

**Relationships:**

| Relationship | Target | Properties | Description |
|--------------|--------|------------|-------------|
| `OWNS_FILESYSTEM` | Tree | - | Points to root filesystem tree |
| `HAS_PREVIOUS` | Commit | - | Links to parent commit (history chain) |
| `HAS_PLUGIN_RUN` | PluginRun | - | Tracks plugin execution status |

### Tree

Represents a directory in the filesystem (Merkle tree node).

| Property | Type | Description |
|----------|------|-------------|
| `hash` | string | Unique Merkle hash |
| `sha1sum` | string | SHA1 checksum |

**Relationships:**

| Relationship | Target | Properties | Description |
|--------------|--------|------------|-------------|
| `HAS_CHILD_TREE` | Tree | `name` (string) | Child directory |
| `HAS_CHILD_BLOB` | Blob | `name` (string) | Child file |

### Blob

Represents a file in the filesystem (Merkle tree leaf).

| Property | Type | Description |
|----------|------|-------------|
| `hash` | string | Unique content hash |
| `sha1sum` | string | SHA1 checksum |

**Relationships:**

Blobs are the attachment point for all plugin-generated data. See plugin sections below.

### PluginRun

Tracks when plugins have been executed on a commit.

| Property | Type | Description |
|----------|------|-------------|
| `filetype` | datetime | When FileTypePlugin last ran |
| `winreg` | datetime | When WinRegistryPlugin last ran |
| `symbols` | datetime | When SymbolsPlugin last ran |

---

## FileTypePlugin

Identifies MIME types for all files in the filesystem.

```mermaid
graph LR
    Blob -->|HAS_MIME_TYPE| MimeType
```

### MimeType

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `mime` | string | UNIQUE | MIME type identifier |

**Example values:** `application/pdf`, `application/vnd.microsoft.portable-executable`, `text/plain`

**Relationships:**

| Relationship | Source | Properties | Description |
|--------------|--------|------------|-------------|
| `HAS_MIME_TYPE` | Blob | - | Links file to its detected MIME type |

---

## WinRegistryPlugin

Parses Windows Registry hive files and creates a hierarchical representation of keys and values.

```mermaid
graph TD
    Blob -->|"HAS_WINREG {name}"| WinRegKey["WinRegKey (root)"]
    WinRegKey -->|"HAS_CHILD {name}"| WinRegKey2[WinRegKey]
    WinRegKey -->|"HAS_CHILD {name}"| WinRegValue
    WinRegKey2 -->|"HAS_CHILD {name}"| WinRegKey3[WinRegKey]
    WinRegKey2 -->|"HAS_CHILD {name}"| WinRegValue2[WinRegValue]
```

### WinRegKey

Represents a Windows Registry key.

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `hash` | string | UNIQUE | Merkle hash of key and all descendants |

### WinRegValue

Represents a Windows Registry value.

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `hash` | string | UNIQUE | Hash computed from name, value, and type |
| `value` | string | - | The value data (stored as string for 64-bit compatibility) |
| `type` | string | - | Registry value type (REG_SZ, REG_DWORD, REG_QWORD, etc.) |

### Relationships

| Relationship | Source | Target | Properties | Description |
|--------------|--------|--------|------------|-------------|
| `HAS_WINREG` | Blob | WinRegKey | `name` (string) | Connects hive file to root key |
| `HAS_CHILD` | WinRegKey | WinRegKey \| WinRegValue | `name` (string) | Parent-child hierarchy |

### Hive File Mapping

The plugin processes hive files at these Windows paths, ignoring case (`/WINNT` is also searched instead of `/Windows`):

| Windows Path | Registry Root |
|--------------|---------------|
| `/Windows/System32/config/SAM` | `HKEY_LOCAL_MACHINE\SAM` |
| `/Windows/System32/config/SECURITY` | `HKEY_LOCAL_MACHINE\SECURITY` |
| `/Windows/System32/config/SOFTWARE` | `HKEY_LOCAL_MACHINE\SOFTWARE` |
| `/Windows/System32/config/SYSTEM` | `HKEY_LOCAL_MACHINE\SYSTEM` |
| `/Windows/System32/config/DEFAULT` | `HKEY_USERS\.Default` |
| `/Boot/BCD` or `/EFI/Microsoft/Boot/BCD` | `HKEY_LOCAL_MACHINE\BCD00000000` |

---

## SymbolsPlugin

Extracts debugging symbols and type information from Windows PE files by parsing their associated PDB files.

```mermaid
graph TD
    Blob -->|"HAS_SYMBOL {name}"| Symbol
    Blob -->|"HAS_STRUCT {name}"| Struct
    Struct -->|"HAS_FIELD {name}"| StructField
```

### Symbol

Represents a symbol (function, variable) from a PE file.

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `hash` | string | UNIQUE | SHA1 hash of the address |
| `address` | string | - | Memory address (stored as string for 64-bit precision) |

### Struct

Represents a Windows structure, union, or enum definition.

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `hash` | string | UNIQUE | Merkle hash of the type definition |
| `size` | integer | - | Size in bytes |
| `kind` | string | - | Type kind: `Struct`, `Union`, or `Enum` |

### StructField

Represents a field within a struct or union.

| Property | Type | Constraints | Description |
|----------|------|-------------|-------------|
| `hash` | string | UNIQUE | Merkle hash of the field |
| `offset` | integer | - | Byte offset within parent struct |
| `data_type` | string | - | JSON-encoded type information |

#### JSON Representation by Type Case

The `data_type` property holds the complete type hierarchy as a JSON string.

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

#### Common Type Queries

##### Get all fields of a struct with their types

```cypher
MATCH (s:Struct {name: "_LINKED_LIST"})-[r:HAS_FIELD]->(f:StructField)
RETURN r.name AS field_name,
       f.offset AS offset,
       f.data_type AS type_json
ORDER BY f.offset
```

##### Find fields containing arrays (using JSON parsing)

**Note**: Requires APOC plugin for JSON parsing.

```cypher
MATCH (s:Struct)-[r:HAS_FIELD]->(f:StructField)
WHERE f.data_type CONTAINS '"kind": "Array"'
RETURN s.name AS struct_name,
       r.name AS field_name,
       f.data_type AS type_json
LIMIT 100
```

##### Find recursive/self-referential types

```cypher
MATCH (s:Struct {name: "_LINKED_LIST"})-[:HAS_FIELD]->(f:StructField)
WHERE f.data_type CONTAINS '"name": "_LINKED_LIST"'
RETURN s.name AS struct_name,
       f.data_type AS self_referential_field
```

### Relationships

| Relationship | Source | Target | Properties | Description |
|--------------|--------|--------|------------|-------------|
| `HAS_SYMBOL` | Blob | Symbol | `name` (string) | Links PE file to symbol |
| `HAS_STRUCT` | Blob | Struct | `name` (string) | Links PE file to type definition |
| `HAS_FIELD` | Struct | StructField | `name` (string) | Links struct to its fields |

### Supported PE Files

Currently processes these files (when detected as PE MIME type):
- `ntoskrnl.exe`
- `ntdll.dll`
- `kernel32.dll`
- `win32kfull.sys`
- `win32kbase.sys`
- `win32k.sys`

---

## Complete Entity-Relationship Diagram

```mermaid
erDiagram
    Commit ||--o| Tree : OWNS_FILESYSTEM
    Commit ||--o| Commit : HAS_PREVIOUS
    Commit ||--o| PluginRun : HAS_PLUGIN_RUN

    Tree ||--o{ Tree : HAS_CHILD_TREE
    Tree ||--o{ Blob : HAS_CHILD_BLOB

    Blob ||--o| MimeType : HAS_MIME_TYPE
    Blob ||--o{ WinRegKey : HAS_WINREG
    Blob ||--o{ Symbol : HAS_SYMBOL
    Blob ||--o{ Struct : HAS_STRUCT

    WinRegKey ||--o{ WinRegKey : HAS_CHILD
    WinRegKey ||--o{ WinRegValue : HAS_CHILD

    Struct ||--o{ StructField : HAS_FIELD

    Commit {
        string hash UK
        string sha1sum UK
        string name
        datetime date
        string description
    }

    Tree {
        string hash UK
        string sha1sum UK
    }

    Blob {
        string hash UK
        string sha1sum UK
    }

    PluginRun {
        datetime filetype
        datetime winreg
        datetime symbols
    }

    MimeType {
        string mime UK
    }

    WinRegKey {
        string hash UK
    }

    WinRegValue {
        string hash UK
        string value
        string type
    }

    Symbol {
        string hash UK
        string address
    }

    Struct {
        string hash UK
        int size
        string kind
    }

    StructField {
        string hash UK
        int offset
        string data_type
    }
```

---

## Constraints

All unique constraints are created automatically by each plugin via the `constraints_data()` method:

| Label | Property | Created By |
|-------|----------|------------|
| `MimeType` | `mime` | FileTypePlugin |
| `WinRegKey` | `hash` | WinRegistryPlugin |
| `WinRegValue` | `hash` | WinRegistryPlugin |
| `Symbol` | `hash` | SymbolsPlugin |
| `Struct` | `hash` | SymbolsPlugin |
| `StructField` | `hash` | SymbolsPlugin |
