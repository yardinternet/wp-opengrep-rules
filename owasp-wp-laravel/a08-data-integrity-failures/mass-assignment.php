<?php
function create_item(WP_REST_Request $request) {
    // ruleid: mass-assignment
    return wp_insert_post($request->get_params());
}
class ApplicantController {
    public function store(Request $request) {
        // ruleid: mass-assignment
        Applicant::create($request->all());
        // ok: mass-assignment
        Applicant::create($request->only(['name', 'email']));
    }
    public function update(Request $request, Applicant $applicant) {
        // ruleid: mass-assignment
        $applicant->update($request->all());
        $data = $request->input();
        // ruleid: mass-assignment
        $applicant->fill($data)->save();
        // ruleid: mass-assignment
        Applicant::updateOrCreate(['email' => $applicant->email], $request->json()->all());
        // ok: mass-assignment
        $applicant->update($request->validated());
        // ok: mass-assignment
        $applicant->fill(Arr::only($data, ['name', 'phone']));
        // ok: mass-assignment
        Applicant::create(['name' => $request->input('name'), 'email' => $request->input('email')]);
    }
}
function save_profile() {
    // ruleid: mass-assignment
    wp_update_user(array_merge(['ID' => get_current_user_id()], $_POST));
    // ok: mass-assignment
    wp_update_user(['ID' => get_current_user_id(), 'display_name' => sanitize_text_field($_POST['display_name'])]);
    // ok: mass-assignment
    wp_update_user(array_merge(['ID' => get_current_user_id()], wp_array_slice_assoc($_POST, ['first_name', 'last_name'])));
}
function log_submission(WP_REST_Request $request) {
    global $wpdb;
    // ruleid: mass-assignment
    $wpdb->insert($wpdb->prefix . 'owc_submissions', $request->get_json_params());
}
class Profile {
    public function save() {
        $this->store($_POST);
        $this->store(wp_array_slice_assoc($_POST, ['first_name', 'last_name']));
    }
    private function store(array $data) {
        $data['ID'] = get_current_user_id();
        // ruleid: mass-assignment
        wp_update_user($data);
    }
}
