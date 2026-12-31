/* SPDX-License-Identifier: GPL-2.0-only */
#include <shim.h>
#ifndef SHIM_ACPI_H
#define SHIM_ACPI_H
/* The shapes of ACPICA's results; reading the tables through macOS comes later, until then there is no handle and rtw89 takes its defaults. */
typedef void *acpi_handle; typedef u32 acpi_status; typedef char *acpi_string;
enum { ACPI_TYPE_ANY, ACPI_TYPE_INTEGER, ACPI_TYPE_STRING, ACPI_TYPE_BUFFER, ACPI_TYPE_PACKAGE };
union acpi_object { u32 type; struct { u32 type; u64 value; } integer; struct { u32 type, length; char *pointer; } string; struct { u32 type, length; u8 *pointer; } buffer; struct { u32 type, count; union acpi_object *elements; } package; };
struct acpi_buffer { u64 length; void *pointer; }; struct acpi_object_list { u32 count; union acpi_object *pointer; };
#define ACPI_ALLOCATE_BUFFER (~0ull)
#define ACPI_FAILURE(s) ((s) != 0)
#define ACPI_SUCCESS(s) ((s) == 0)
#define ACPI_HANDLE(d) ((acpi_handle)NULL)
#define ACPI_FREE(p) kfree(p)
static inline acpi_status acpi_get_handle(acpi_handle h, acpi_string n, acpi_handle *o) { return 1; }
static inline acpi_status acpi_evaluate_object(acpi_handle h, acpi_string n, struct acpi_object_list *a, struct acpi_buffer *b) { return 1; }
static inline union acpi_object *acpi_evaluate_dsm(acpi_handle h, const guid_t *g, u64 rev, u64 func, union acpi_object *a) { return NULL; }
#endif
