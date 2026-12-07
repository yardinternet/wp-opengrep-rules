<?php
// ruleid: wp-add-query-arg-xss
echo '<a href="' . add_query_arg('paged', 2) . '">Next</a>';
$url = remove_query_arg('filter');
// ruleid: wp-add-query-arg-xss
echo "<a href='$url'>Reset</a>";
// ok: wp-add-query-arg-xss
echo '<a href="' . esc_url(add_query_arg('paged', 2)) . '">Next</a>';
// ruleid: wp-add-query-arg-xss
printf('<form action="%s" method="post">', add_query_arg(['action' => 'export']));
// ok: wp-add-query-arg-xss
echo '<a href="' . add_query_arg('paged', 2, get_permalink()) . '">Next</a>';
// ok: wp-add-query-arg-xss
echo '<a href="' . add_query_arg(['tab' => 'mail'], admin_url('options-general.php')) . '">Mail</a>';
// ok: wp-add-query-arg-xss
echo '<a href="' . remove_query_arg('filter', home_url('/vacatures/')) . '">Reset</a>';
$redirect = add_query_arg('updated', 1);
// ok: wp-add-query-arg-xss
wp_safe_redirect($redirect);
function pagination_url() {
    return add_query_arg('paged', 2);
}
function pagination() {
    // ruleid: wp-add-query-arg-xss
    echo '<a href="' . pagination_url() . '">Next</a>';
    // ok: wp-add-query-arg-xss
    echo '<a href="' . esc_url(pagination_url()) . '">Next</a>';
}
