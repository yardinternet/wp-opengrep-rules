<?php
// ruleid: laravel-raw-query-interpolation
$q->whereRaw("status = '$status'");
// ok: laravel-raw-query-interpolation
$q->whereRaw('status = ?', [$status]);
// ok: laravel-raw-query-interpolation
$query->orderByRaw('FIELD(ID, ' . $this->attributes->stickyPostID() . ') DESC');
// ok: laravel-raw-query-interpolation
$query->orderByRaw('FIELD(ID, ' . (int) $id . ') DESC');
// ruleid: laravel-raw-query-interpolation
$rows = DB::select("SELECT * FROM vacancies WHERE city = '{$city}'");
// ruleid: laravel-raw-query-interpolation
$q->select(DB::raw('count(*) as total, ' . $column));
// ruleid: laravel-raw-query-interpolation
$q->selectRaw($column . ' as label');
// ruleid: laravel-raw-query-interpolation
$rows = Vacancy::whereRaw("status = '$status'")->get();
// ok: laravel-raw-query-interpolation
$rows = DB::select('SELECT * FROM vacancies WHERE city = ?', [$city]);
// ok: laravel-raw-query-interpolation
$q->select(DB::raw('count(*) as total'));
// ok: laravel-raw-query-interpolation
$q->where('status', "$status");
// ok: laravel-raw-query-interpolation
$q->select(DB::raw('FIELD(ID, ' . intval($id) . ') AS pos'));
// ok: laravel-raw-query-interpolation
DB::statement('UPDATE vacancies SET views = views + 1 WHERE id = ' . (int) $id . '');
// ok: laravel-raw-query-interpolation
$rows = DB::select('SELECT * FROM vacancies WHERE id = ' . $vacancy->getID() . ' LIMIT 1');
// ruleid: laravel-raw-query-interpolation
DB::statement('UPDATE vacancies SET views = views + 1 WHERE slug = ' . $slug . '');
