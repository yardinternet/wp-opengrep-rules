<?php
class SearchController {
    public function index(Request $request) {
        $q = $request->input('q');
        // ruleid: laravel-sql-injection
        $rows = DB::select("select * from vacancies where title like '%$q%'");
        // ruleid: laravel-sql-injection
        Vacancy::query()->whereRaw("city = '" . request()->query('city') . "'")->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->orderBy($request->input('sort'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->whereRaw('city = ?', [$request->input('city')])->get();
        // ruleid: laravel-sql-injection
        DB::statement('UPDATE vacancies SET views = views + 1 WHERE slug = "' . $request->route('slug') . '"');
        // ruleid: laravel-sql-injection
        $count = DB::table('vacancies')->select(DB::raw('count(*) as total, ' . $request->query('group')))->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->groupBy(request('group'))->get();
        // ruleid: laravel-sql-injection
        Vacancy::selectRaw("count(*) as n, {$request->input('field')}")->get();
        // ruleid: laravel-sql-injection
        Vacancy::orderBy($request->input('sort'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->havingRaw('count(*) > ' . (int) $request->input('min'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->orderBy('published_at', $request->input('dir') === 'asc' ? 'asc' : 'desc')->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where('city', $request->input('city'))->get();
        $sort = in_array($request->input('sort'), ['title', 'published_at'], true) ? $request->input('sort') : 'published_at';
        // ok: laravel-sql-injection
        Vacancy::query()->orderBy($sort)->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->where($request->input('column'), 'open')->get();
        $col = $request->query('filter');
        // ruleid: laravel-sql-injection
        Vacancy::query()->orWhereIn($col, [1, 2])->get();
        // ruleid: laravel-sql-injection
        Vacancy::whereNull($request->input('field'))->get();
        // ruleid: laravel-sql-injection
        DB::table('vacancies')->whereColumn($request->input('a'), 'updated_at')->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where('status', '=', $request->input('status'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->whereIn('id', $request->input('ids'))->orWhere('city', 'like', $request->input('q'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where(['city' => $request->input('city')])->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where(function ($q) use ($request) { $q->where('a', $request->input('a')); })->get();
    }
}
class ReportController {
    public function index(Request $request) {
        return $this->sorted($request->input('sort'));
    }
    private function sorted($column) {
        // ruleid: laravel-sql-injection
        return DB::select("SELECT * FROM reports ORDER BY $column");
    }
}
