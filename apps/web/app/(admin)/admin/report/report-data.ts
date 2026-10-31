// Month availability must include history beyond the API's per-request row limit.
export async function fetchAllReportRows<T, E>(
  fetchPage: (from: number, to: number) => PromiseLike<{
    data: T[] | null;
    error: E | null;
  }>,
) {
  const rows: T[] = [];
  const pageSize = 1000;

  while (true) {
    const { data, error } = await fetchPage(rows.length, rows.length + pageSize - 1);
    if (error) {
      return { data: rows, error };
    }
    if (!data?.length) {
      return { data: rows, error: null };
    }
    rows.push(...data);
    // Continue until empty, including when the API caps pages below pageSize.
  }
}
