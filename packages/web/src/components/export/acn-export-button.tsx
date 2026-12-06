// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
//
// ACN export — the Italian differentiator, previously reachable only by
// reading the OpenAPI schema.
//
// GET /acn-export/art18 and /acn-export/bia shape the vendor inventory and the
// business-impact analysis for the ACN portal. They are the single feature that
// distinguishes this platform from a generic scanner in the market it is aimed
// at, and no screen linked to either.
//
// Each button says what its file is. The supplier export carries the five
// fields of art. 18 of Determinazione ACN 314287/2026 and names, per supplier,
// the ones still missing; its layout is this platform's own, and the values go
// into the annual update on the ACN Portal. The BIA export is still the
// platform's internal model. A customer who believes a file is an official ACN
// format and finds out otherwise at the portal is worse off than one who was
// told.

"use client"

import { useState } from "react"
import { toast } from "sonner"
import { useTranslations } from "next-intl"
import { Download, Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { errorMessage } from "@/lib/utils"

interface Props {
  kind: "art18" | "bia"
  fetcher: () => Promise<unknown>
}

export function AcnExportButton({ kind, fetcher }: Props) {
  const t = useTranslations("acnExport")
  const [loading, setLoading] = useState(false)
  const notice = t(kind === "art18" ? "art18Notice" : "biaNotice")

  const run = async () => {
    setLoading(true)
    try {
      const payload = await fetcher()
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: "application/json",
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement("a")
      a.href = url
      a.download = `acn-${kind}-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
      toast.success(t("done"), { description: notice })
    } catch (err: unknown) {
      toast.error(t("failed"), { description: errorMessage(err) })
    } finally {
      setLoading(false)
    }
  }

  return (
    <Button variant="outline" onClick={run} disabled={loading} title={notice}>
      {loading ? (
        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
      ) : (
        <Download className="mr-2 h-4 w-4" />
      )}
      {t(kind === "art18" ? "art18" : "bia")}
    </Button>
  )
}
