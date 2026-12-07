// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public

import { describe, expect, it } from "vitest"
import { buildPayload, missingRequired, type FieldShape } from "@/lib/entity-form"

const FIELDS: FieldShape[] = [
  { name: "name", type: "text", required: true },
  { name: "confidentiality_years", type: "number" },
  { name: "notes", type: "textarea" },
  { name: "dependent_asset_ids", type: "multiselect" },
]

describe("buildPayload", () => {
  it("sends a multiselect even when nothing is ticked, so a list can be cleared", () => {
    const payload = buildPayload(FIELDS, { name: "p", confidentiality_years: "", notes: "", dependent_asset_ids: [] })
    expect(payload).toEqual({ name: "p", dependent_asset_ids: [] })
  })

  it("sends the ticked options as they are", () => {
    const payload = buildPayload(FIELDS, { name: "p", dependent_asset_ids: ["a", "b"] })
    expect(payload.dependent_asset_ids).toEqual(["a", "b"])
  })

  it("sends an empty list for a multiselect the values do not carry", () => {
    expect(buildPayload(FIELDS, { name: "p" }).dependent_asset_ids).toEqual([])
  })

  it("leaves other empty fields out and coerces numbers", () => {
    expect(buildPayload(FIELDS, { name: "p", confidentiality_years: "30", notes: "" })).toEqual({
      name: "p",
      confidentiality_years: 30,
      dependent_asset_ids: [],
    })
  })
})

describe("missingRequired", () => {
  it("counts an empty required multiselect as missing", () => {
    const fields: FieldShape[] = [{ name: "assets", type: "multiselect", required: true }]
    expect(missingRequired(fields, { assets: [] })).toEqual(["assets"])
    expect(missingRequired(fields, { assets: ["a"] })).toEqual([])
  })

  it("names the empty required fields only", () => {
    expect(missingRequired(FIELDS, { name: "" })).toEqual(["name"])
    expect(missingRequired(FIELDS, { name: "p" })).toEqual([])
  })
})
