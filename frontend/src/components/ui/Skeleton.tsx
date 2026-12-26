export function SkeletonLine({ className = 'h-4 w-full' }: { className?: string }) {
  return <div className={`skeleton ${className}`} aria-hidden="true" />;
}

export function SkeletonCard({ height = 'h-24' }: { height?: string }) {
  return (
    <div className="surface-card p-5 space-y-3" aria-hidden="true">
      <div className="skeleton h-3 w-24" />
      <div className={`skeleton ${height} w-full`} />
    </div>
  );
}

export function PageSkeleton() {
  return (
    <div className="p-6 max-w-[1600px] mx-auto space-y-5 fade-in" role="status" aria-label="Loading view">
      <div className="flex justify-between items-end">
        <div className="space-y-2">
          <div className="skeleton h-7 w-56" />
          <div className="skeleton h-4 w-80" />
        </div>
        <div className="skeleton h-9 w-36" />
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <SkeletonCard height="h-10" />
        <SkeletonCard height="h-10" />
        <SkeletonCard height="h-10" />
        <SkeletonCard height="h-10" />
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2"><SkeletonCard height="h-64" /></div>
        <SkeletonCard height="h-64" />
      </div>
    </div>
  );
}
