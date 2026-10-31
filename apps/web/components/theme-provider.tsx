"use client";

import * as React from "react";
import { ThemeProvider as NextThemesProvider } from "next-themes";

export function ThemeProvider({
  children,
  ...props
}: React.ComponentProps<typeof NextThemesProvider>) {
  return (
    <NextThemesProvider
      {...props}
      // RootLayout initializes the theme through next/script before hydration.
      // Keep next-themes' duplicate bootstrap inert when React mounts it.
      scriptProps={{ ...props.scriptProps, type: "application/x-next-themes" }}
    >
      {children}
    </NextThemesProvider>
  );
}
