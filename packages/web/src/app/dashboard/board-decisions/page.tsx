// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"use client"

import { useState } from "react"
import { toast } from "sonner"
import { useTranslations } from "next-intl"
import { parseISO } from "date-fns"
import { Gavel, Loader2, Plus, Replace } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Button } from "@/components/ui/button"
import { EntityFormDialog, type FieldSpec, type EntityValues } from "@/components/forms/entity-form-dialog"
import { useBoardDecisions, useBoardDecisionCoverage, useRecordBoardDecision } from "@/hooks/use-board-decisions"
import { useDocumentTitle } from "@/hooks/use-document-title"
import { useFormatDate } from "@/lib/dates"
import type { BoardDecision, BoardDecisionCreate } from "@/lib/api-client"

// Same order as KINDS and ACN_APPROVAL_MEASURES in app/routers/board_decisions.py.
const KINDS = ["measures_approval", "oversight", "training", "incident_briefing", "other"] as const
const MEASURES = ["GV.RR-02", "GV.PO-01", "ID.RA-05", "ID.RA-06", "ID.RA-08", "ID.IM-04", "PR.AT-01", "RS.MA-01"] as const

// next-intl reads dots as nesting, so a measure code is keyed as GV_RR_02.
const measureKey = (code: string) => code.replace(/[.-]/g, "_")
const measureField = (code: string) => `measure_${measureKey(code)}`

const splitList = (value: unknown) =>
  String(value ?? "")
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)

export default function BoardDecisionsPage() {
  const t = useTranslations("boardDecisions")
  useDocumentTitle(t("title"))
  const formatDate = useFormatDate()
  // decided_on is a calendar date: parse it as local, not as UTC midnight.
  const day = (value: string | null | undefined) => (value ? formatDate(parseISO(value)) : "—")

  const { data, isLoading } = useBoardDecisions()
  const { data: coverage } = useBoardDecisionCoverage()
  const record = useRecordBoardDecision()
  const items: BoardDecision[] = data?.items ?? []

  const [dialogOpen, setDialogOpen] = useState(false)
  const [superseding, setSuperseding] = useState<BoardDecision | null>(null)

  const kindLabel = (kind: string) => (t.has(`kinds.${kind}`) ? t(`kinds.${kind}`) : kind)
  const measureLabel = (code: string) =>
    t.has(`measures.${measureKey(code)}`) ? t(`measures.${measureKey(code)}`) : code

  const fields: FieldSpec[] = [
    { name: "decided_on", label: t("decidedOn"), type: "date", required: true },
    { name: "kind", label: t("kind"), type: "select", required: true,
      options: KINDS.map((k) => ({ value: k, label: kindLabel(k) })) },
    { name: "body", label: t("body"), type: "text", required: true, placeholder: t("bodyPlaceholder"), full: true },
    { name: "title", label: t("decisionTitle"), type: "text", required: true, full: true },
    { name: "text", label: t("text"), type: "textarea", required: true, hint: t("textHint"), full: true },
    { name: "minutes_ref", label: t("minutesRef"), type: "text", hint: t("minutesRefHint") },
    { name: "governance_items", label: t("governanceItems"), type: "text", placeholder: "G-03, G-04",
      hint: t("governanceItemsHint") },
    ...MEASURES.map((code): FieldSpec => ({
      name: measureField(code), label: `${code} ${measureLabel(code)}`, type: "checkbox", full: true,
    })),
  ]

  // Superseding starts from the decision being corrected, so only what was
  // wrong has to be changed.
  const toForm = (d: BoardDecision): EntityValues => {
    const values: EntityValues = {
      decided_on: d.decided_on,
      kind: d.kind,
      body: d.body,
      title: d.title,
      text: d.text,
      minutes_ref: d.minutes_ref ?? "",
      governance_items: d.governance_items.join(", "),
    }
    for (const code of MEASURES) values[measureField(code)] = d.acn_measures.includes(code)
    return values
  }

  const openRecord = () => { setSuperseding(null); setDialogOpen(true) }
  const openSupersede = (d: BoardDecision) => { setSuperseding(d); setDialogOpen(true) }

  const submit = async (values: EntityValues) => {
    const payload: BoardDecisionCreate = {
      decided_on: String(values.decided_on),
      kind: String(values.kind),
      body: String(values.body),
      title: String(values.title),
      text: String(values.text),
      minutes_ref: values.minutes_ref ? String(values.minutes_ref) : undefined,
      governance_items: splitList(values.governance_items),
      acn_measures: MEASURES.filter((code) => values[measureField(code)] === true),
      supersedes_id: superseding?.id,
    }
    try {
      await record.mutateAsync(payload)
      toast.success(superseding ? t("superseded") : t("recorded"))
      setDialogOpen(false)
    } catch (err) {
      toast.error(t("recordFailed"), { description: err instanceof Error ? err.message : undefined })
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-1">
        <div className="flex items-center gap-2">
          <Gavel className="h-6 w-6 text-primary" aria-hidden="true" />
          <h1 className="text-2xl font-bold tracking-tight">{t("title")}</h1>
        </div>
        <p className="text-muted-foreground">{t("subtitle")}</p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted-foreground max-w-2xl">{t("appendOnlyNote")}</p>
        <Button onClick={openRecord}>
          <Plus className="mr-2 h-4 w-4" aria-hidden="true" />
          {t("record")}
        </Button>
      </div>

      {coverage && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {t("coverageTitle", { approved: coverage.approved, total: coverage.total })}
            </CardTitle>
            <CardDescription>{t("coverageDescription")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="grid gap-2 sm:grid-cols-2">
              {coverage.measures.map((m) => (
                <li key={m.measure} className="flex items-baseline justify-between gap-3 rounded-md border px-3 py-2">
                  <span className="text-sm">
                    <span className="font-mono text-xs font-semibold">{m.measure}</span>{" "}
                    <span className="text-muted-foreground">{measureLabel(m.measure)}</span>
                  </span>
                  {m.last_approved_on ? (
                    <span className="shrink-0 text-sm tabular-nums">{day(m.last_approved_on)}</span>
                  ) : (
                    <Badge variant="outline" className="shrink-0 text-amber-600 dark:text-amber-400">{t("notRecorded")}</Badge>
                  )}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" aria-hidden="true" />
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-20 text-center px-4">
              <div className="rounded-full border border-primary/20 bg-primary/5 p-6 mb-5">
                <Gavel className="h-9 w-9 text-primary opacity-80" aria-hidden="true" />
              </div>
              <h3 className="text-xl font-semibold mb-1.5">{t("empty")}</h3>
              <p className="text-muted-foreground max-w-md">{t("emptyDescription")}</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-32">{t("decidedOn")}</TableHead>
                  <TableHead>{t("decisionTitle")}</TableHead>
                  <TableHead className="w-48">{t("kind")}</TableHead>
                  <TableHead className="w-56">{t("links")}</TableHead>
                  <TableHead className="w-32">{t("status")}</TableHead>
                  <TableHead className="w-28 text-right">{t("actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((d) => (
                  <TableRow key={d.id} className={d.superseded_by ? "opacity-60" : undefined}>
                    <TableCell className="tabular-nums">{day(d.decided_on)}</TableCell>
                    <TableCell>
                      <p className="font-medium">{d.title}</p>
                      <p className="text-xs text-muted-foreground">
                        {d.body}{d.minutes_ref ? ` · ${d.minutes_ref}` : ""}
                      </p>
                      <p className="mt-1 line-clamp-2 text-sm text-muted-foreground" title={d.text}>{d.text}</p>
                    </TableCell>
                    <TableCell className="text-sm">{kindLabel(d.kind)}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {[...d.governance_items, ...d.acn_measures].map((code) => (
                          <Badge key={code} variant="secondary" className="font-mono text-[10px]">{code}</Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="text-sm">
                      {d.superseded_by ? (
                        <Badge variant="outline">{t("statusSuperseded")}</Badge>
                      ) : d.supersedes_id ? (
                        <Badge variant="secondary">{t("statusCorrection")}</Badge>
                      ) : (
                        <span className="text-muted-foreground">{t("statusInForce")}</span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {!d.superseded_by && (
                        <Button variant="ghost" size="sm" onClick={() => openSupersede(d)}
                          aria-label={t("supersede")} title={t("supersede")}>
                          <Replace className="h-4 w-4" aria-hidden="true" />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <EntityFormDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        title={superseding ? t("supersede") : t("record")}
        description={superseding ? t("supersedeDescription") : t("formDescription")}
        fields={fields}
        initialValues={superseding ? toForm(superseding) : undefined}
        submitting={record.isPending}
        onSubmit={submit}
      />
    </div>
  )
}
