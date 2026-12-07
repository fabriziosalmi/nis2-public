// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
//
// The two decisions EntityFormDialog makes about its values, kept out of the
// component so they can be tested without a DOM (see vitest.config.ts).

export type FieldKind = "text" | "email" | "number" | "textarea" | "date" | "select" | "checkbox" | "multiselect"

export type FieldShape = { name: string; type: FieldKind; required?: boolean }

export type EntityValues = Record<string, unknown>

function isBlank(value: unknown): boolean {
  return value === "" || value === undefined || value === null || (Array.isArray(value) && value.length === 0)
}

/** The required fields the user left empty, by name. */
export function missingRequired(fields: FieldShape[], values: EntityValues): string[] {
  return fields.filter((f) => f.required && isBlank(values[f.name])).map((f) => f.name)
}

/**
 * The value a field opens with, from what the API returned. A date field gets
 * the calendar day of a timestamp: the API returns some dates as datetimes
 * ("2027-01-31T00:00:00Z"), which an <input type="date"> refuses and shows
 * blank. The day is taken as written, without converting the time zone.
 */
export function seedValue(field: FieldShape, provided: unknown): unknown {
  if (field.type === "date" && typeof provided === "string" && /^\d{4}-\d{2}-\d{2}T/.test(provided)) {
    return provided.slice(0, 10)
  }
  return provided
}

/**
 * What the form sends. Empty fields are left out, so a PATCH carries only what
 * the user filled; numbers are coerced, because an <input type="number"> yields
 * a string and the API rejects "3" where it wants 3. A multiselect is always
 * sent, even empty: unticking the last option must be able to clear the list.
 */
export function buildPayload(fields: FieldShape[], values: EntityValues): EntityValues {
  const payload: EntityValues = {}
  for (const f of fields) {
    const v = values[f.name]
    if (f.type === "multiselect") {
      payload[f.name] = Array.isArray(v) ? v : []
      continue
    }
    if (v === "" || v === undefined || v === null) continue
    payload[f.name] = f.type === "number" ? Number(v) : v
  }
  return payload
}
