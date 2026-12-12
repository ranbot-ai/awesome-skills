---
name: code-showcase-react-ui-patterns
description: Use when a React list flashes a loading spinner on refresh, error handling hides a retry, or a form accepts duplicate submissions. Includes a standalone React web example. 
category: Document Processing
source: antigravity
tags: [typescript, react, api, claude, ai, design, document, security, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/code-showcase-react-ui-patterns
---


# React UI Patterns
## When to Use

Use this Claude Code Showcase edition to reproduce a state transition in a standalone React web component. For a general design checklist across a project, see `react-ui-patterns`. For network cache configuration or server retry policies, use the relevant client or server documentation.

## Loading and error states

Start with the request that failed. Distinguish an initial load from a refresh, and missing data from a successful empty result. Reuse cached rows only when they still belong to the same user, query and permissions. Clear them on a scope change. Show a retry without exposing raw exceptions.

### React web example

Save as `Results.tsx` in a React project with the automatic JSX runtime. The parent owns fetching and passes a stable ID for each row. Omit `items` until the first successful response. Set `failed` on error and clear it after recovery.

```tsx
type ResultsProps = {
  items?: ReadonlyArray<{ id: string; label: string }>;
  loading: boolean;
  failed: boolean;
  retry: () => void;
};

export function Results({ items, loading, failed, retry }: ResultsProps) {
  if (!items && loading) return <p role="status">Loading…</p>;
  if (!items) {
    return (
      <div role="alert">
        {failed ? 'Could not load results.' : 'Results unavailable.'}
        <button type="button" onClick={retry}>Try again</button>
      </div>
    );
  }
  return (
    <section aria-label="Results">
      {loading && <p role="status">Refreshing…</p>}
      {failed && !loading && (
        <div role="alert">
          Refresh failed. Showing previous results.
          <button type="button" onClick={retry}>Try again</button>
        </div>
      )}
      {items.length === 0
        ? <p>No results found.</p>
        : <ul>{items.map(item => <li key={item.id}>{item.label}</li>)}</ul>}
    </section>
  );
}
```

### Verify the transitions

1. Start without items and delay the response. Expect a loading status, then an empty message for `[]`. An idle query with no response must not claim there are zero results.
2. Provide one row and trigger a refresh. Keep the row visible. Force a refresh failure and verify the row and retry control remain available.
3. Activate retry with the keyboard. Check that the parent starts one request, clears the alert after success and restores focus appropriately. Change the account or query and verify the previous rows disappear.
4. If a check fails, capture the failing props, fix the branch or parent state and repeat that transition. Record a regression test with the project's existing test runner.

The remaining snippets illustrate separate patterns. Supply your own hooks, components and toast API. Keep the React Native list example separate from DOM components.

### Skeleton vs Spinner

| Use Skeleton When | Use Spinner When |
|-------------------|------------------|
| Known content shape | Unknown content shape |
| List/card layouts | Modal actions |
| Initial page load | Button submissions |
| Content placeholders | Inline operations |

## Error Handling Patterns

### The Error Handling Hierarchy

```
1. Inline error (field-level) → Form validation errors
2. Toast notification → Recoverable errors, user can retry
3. Error banner → Page-level errors, data still partially usable
4. Full error screen → Unrecoverable, needs user action
```

### Always Show Errors

**CRITICAL: Never swallow errors silently.**

```typescript
// CORRECT - Error always surfaced to user
const [createItem, { loading }] = useCreateItemMutation({
  onCompleted: () => {
    toast.success({ title: 'Item created' });
  },
  onError: () => {
    // Send only approved, redacted diagnostic fields to telemetry.
    toast.error({ title: 'Failed to create item' });
  },
});

// WRONG - Error silently caught, user has no idea
const [createItem] = useCreateItemMutation({
  onError: (error) => {
    console.error(error); // User sees nothing!
  },
});
```

### Error State Component Pattern

```typescript
interface ErrorStateProps {
  onRetry?: () => void;
  title?: string;
}

const ErrorState = ({ onRetry, title }: ErrorStateProps) => (
  <div className="error-state">
    <Icon name="exclamation-circle" />
    <h3>{title ?? 'Something went wrong'}</h3>
    <p>Unable to load this content. Try again if the problem persists.</p>
    {onRetry && (
      <Button onClick={onRetry}>Try Again</Button>
    )}
  </div>
);
```

## Button State Patterns

### Button Loading State

```tsx
<Button
  onClick={handleSubmit}
  isLoading={isSubmitting}
  disabled={!isValid || isSubmitting}
>
  Submit
</Button>
```

### Disable During Operations

**CRITICAL: Always disable triggers during async operations.**

```tsx
// CORRECT - Button disabled while loading
<Button
  disabled={isSubmitting}
  isLoading={isSubmitting}
  onClick={handleSubmit}
>
  Submit
</Button>

// WRONG - User can tap multiple times
<Button onClick={handleSubmit}>
  {isSubmitting ? 'Submitting...' : 'Submit'}
</Button>
```

## Empty Sta
