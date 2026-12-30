import CheckRounded from "@mui/icons-material/CheckRounded";
import ContentCopyRounded from "@mui/icons-material/ContentCopyRounded";
import { Box, IconButton, Tooltip } from "@mui/material";
import { useEffect, useState } from "react";
import { t, useLocale } from "@/i18n";

export function Copyable({ value }: { value: string }) {
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "flex-start",
        gap: 1,
        p: 2,
        borderRadius: 1.5,
        border: 1,
        borderColor: "divider",
        bgcolor: "background.neutral",
      }}
    >
      <Box
        component="code"
        sx={{
          flex: 1,
          minWidth: 0,
          fontFamily: "monospace",
          fontSize: 13,
          lineHeight: 1.7,
          whiteSpace: "pre-wrap",
          overflowWrap: "anywhere",
          userSelect: "all",
        }}
      >
        {value}
      </Box>
      <CopyButton value={value} />
    </Box>
  );
}

export function CopyButton({ value }: { value: string }) {
  useLocale();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <Tooltip title={copied ? t("已复制") : t("复制")}>
      <IconButton
        size="small"
        aria-label={t("复制")}
        onClick={copy}
        sx={{ flexShrink: 0 }}
      >
        {copied ? (
          <CheckRounded fontSize="small" color="success" />
        ) : (
          <ContentCopyRounded fontSize="small" />
        )}
      </IconButton>
    </Tooltip>
  );
}
