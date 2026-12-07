// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
//
// A field-spec driven create/edit dialog.
//
// Vendors (Art. 21(2)(d)), BIA processes and incidents (Art. 23) all needed the same
// thing at the same time: a form that did not exist, over a REST API that was
// already complete. Their field sets differ too much to share a component
// outright and are too similar to justify three near-identical 200-line forms,
// so each page declares its fields and this renders them.
//
// Deliberately not react-hook-form + zod, which the auth pages use: those
// validate a fixed schema known at build time, whereas the shape here is data.
// Required-field checking is done inline; everything else is the API's job, and
// its 422 detail is surfaced to the caller rather than duplicated client-side.

"use client"

import { useEffect, useState } from "react"
import { useTranslations } from "next-intl"
import { Loader2 } from "lucide-react"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { buildPayload, missingRequired, seedValue, type EntityValues, type FieldKind } from "@/lib/entity-form"

export type FieldSpec = {
  name: string
  label: string
  type: FieldKind
  required?: boolean
  placeholder?: string
  hint?: string
  options?: { value: string; label: string }[]
  min?: number
  max?: number
  /** For a multiselect with no options: what to say instead of an empty box. */
  emptyText?: string
  /** Render this field on its own row rather than sharing the two-column grid. */
  full?: boolean
}

export type { EntityValues }

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  fields: FieldSpec[]
  initialValues?: EntityValues
  submitting?: boolean
  onSubmit: (values: EntityValues) => void | Promise<void>
}

function emptyFor(field: FieldSpec): unknown {
  if (field.type === "checkbox") return false
  if (field.type === "multiselect") return []
  if (field.type === "number") return ""
  return ""
}

export function EntityFormDialog({
  open,
  onOpenChange,
  title,
  description,
  fields,
  initialValues,
  submitting,
  onSubmit,
}: Props) {
  const tc = useTranslations("common")
  const [values, setValues] = useState<EntityValues>({})
  const [missing, setMissing] = useState<string[]>([])

  // Reset on every open so an edit dialog never shows the previous entity's
  // values, and a create dialog never shows the last thing that was edited.
  useEffect(() => {
    if (!open) return
    const seeded: EntityValues = {}
    for (const f of fields) {
      const provided = initialValues?.[f.name]
      seeded[f.name] = provided === undefined || provided === null ? emptyFor(f) : seedValue(f, provided)
    }
    setValues(seeded)
    setMissing([])
    // `fields` and `initialValues` are stable per open in practice; keying the
    // reset on `open` alone avoids clobbering what the user is typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const set = (name: string, value: unknown) =>
    setValues((prev) => ({ ...prev, [name]: value }))

  const submit = async () => {
    const blank = missingRequired(fields, values)
    if (blank.length) {
      setMissing(blank)
      return
    }
    await onSubmit(buildPayload(fields, values))
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description && <DialogDescription>{description}</DialogDescription>}
        </DialogHeader>

        <div className="grid gap-4 py-2 sm:grid-cols-2">
          {fields.map((f) => {
            const invalid = missing.includes(f.name)
            const id = `field-${f.name}`
            return (
              <div
                key={f.name}
                className={`space-y-2 ${f.full || f.type === "textarea" || f.type === "multiselect" ? "sm:col-span-2" : ""}`}
              >
                {f.type !== "checkbox" && f.type !== "multiselect" && (
                  <Label htmlFor={id}>
                    {f.label}
                    {f.required && <span aria-hidden className="ml-1 text-destructive">*</span>}
                  </Label>
                )}

                {f.type === "textarea" ? (
                  <textarea
                    id={id}
                    rows={3}
                    className="flex w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-xs outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50"
                    value={String(values[f.name] ?? "")}
                    placeholder={f.placeholder}
                    aria-invalid={invalid}
                    aria-describedby={f.hint ? `${id}-hint` : undefined}
                    onChange={(e) => set(f.name, e.target.value)}
                  />
                ) : f.type === "select" ? (
                  <Select
                    value={String(values[f.name] ?? "")}
                    onValueChange={(v) => set(f.name, v)}
                  >
                    <SelectTrigger id={id} aria-invalid={invalid}>
                      <SelectValue placeholder={f.placeholder} />
                    </SelectTrigger>
                    <SelectContent>
                      {f.options?.map((o) => (
                        <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : f.type === "multiselect" ? (
                  <fieldset
                    id={id}
                    aria-invalid={invalid}
                    aria-describedby={f.hint ? `${id}-hint` : undefined}
                    className="space-y-2"
                  >
                    <legend className="text-sm font-medium leading-none">
                      {f.label}
                      {f.required && <span aria-hidden className="ml-1 text-destructive">*</span>}
                    </legend>
                    {f.options?.length ? (
                      <div className="max-h-48 space-y-1 overflow-y-auto rounded-md border border-input p-2">
                        {f.options.map((o) => {
                          const selected = Array.isArray(values[f.name]) ? (values[f.name] as string[]) : []
                          const optionId = `${id}-${o.value}`
                          return (
                            <label key={o.value} htmlFor={optionId} className="flex items-center gap-2 text-sm">
                              <input
                                id={optionId}
                                type="checkbox"
                                className="h-4 w-4 rounded border-input"
                                checked={selected.includes(o.value)}
                                onChange={(e) =>
                                  set(
                                    f.name,
                                    e.target.checked
                                      ? [...selected, o.value]
                                      : selected.filter((x) => x !== o.value),
                                  )
                                }
                              />
                              {o.label}
                            </label>
                          )
                        })}
                      </div>
                    ) : (
                      <p className="text-sm text-muted-foreground">{f.emptyText}</p>
                    )}
                  </fieldset>
                ) : f.type === "checkbox" ? (
                  <label htmlFor={id} className="flex items-center gap-2 pt-6 text-sm">
                    <input
                      id={id}
                      type="checkbox"
                      className="h-4 w-4 rounded border-input"
                      checked={!!values[f.name]}
                      onChange={(e) => set(f.name, e.target.checked)}
                    />
                    {f.label}
                  </label>
                ) : (
                  <Input
                    id={id}
                    type={f.type}
                    min={f.min}
                    max={f.max}
                    value={String(values[f.name] ?? "")}
                    placeholder={f.placeholder}
                    aria-invalid={invalid}
                    aria-describedby={f.hint ? `${id}-hint` : undefined}
                    onChange={(e) => set(f.name, e.target.value)}
                  />
                )}

                {f.hint && (
                  <p id={`${id}-hint`} className="text-xs text-muted-foreground">{f.hint}</p>
                )}
                {invalid && (
                  <p className="text-xs text-destructive">{tc("fieldRequired")}</p>
                )}
              </div>
            )
          })}
        </div>

        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>{tc("cancel")}</Button>
          <Button onClick={submit} disabled={submitting}>
            {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            {tc("save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
