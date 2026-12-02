import { Box } from "@mui/material";

const icons = import.meta.glob<string>("../assets/provider-icons/*.svg", {
  eager: true,
  import: "default",
  query: "?url",
});

export function ProviderIcon({ icon }: { icon?: string }) {
  return (
    <Box
      component="img"
      src={
        icons[`../assets/provider-icons/${icon}.svg`] ??
        icons["../assets/provider-icons/default.svg"]
      }
      alt=""
      width={20}
      height={20}
      sx={(theme) => ({
        display: "block",
        flexShrink: 0,
        ...(icon === "github" &&
          theme.applyStyles("dark", { filter: "invert(1)" })),
      })}
    />
  );
}
