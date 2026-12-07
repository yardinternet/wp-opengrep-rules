<?php
class Applicant extends Model {
    // ruleid: laravel-model-unguarded
    protected $guarded = [];
}
class Vacancy extends Model {
    // ruleid: laravel-model-unguarded
    protected $guarded = array();
}
class Upload extends Model {
    // ruleid: laravel-model-unguarded
    public $guarded = [];
}
class Attachment extends Model {
    // ruleid: laravel-model-unguarded
    public $guarded = array( );
}
class Document extends Model {
    // ok: laravel-model-unguarded
    protected $guarded = ['id', 'user_id'];
}
class Note extends Model {
    // ok: laravel-model-unguarded
    protected $fillable = [];
}
class DatabaseSeeder extends Seeder {
    public function run() {
        // ruleid: laravel-model-unguarded
        Model::unguard();
        // ruleid: laravel-model-unguarded
        Applicant::unguard();
        // ok: laravel-model-unguarded
        Model::reguard();
    }
}
