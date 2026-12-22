<?php
// Copy to config.php (project root, OUTSIDE public/) OR use public/install.php.
// Never commit real credentials. Without config.php the app runs a labelled
// SQLite DEMO with sample data — do not use demo mode in production.
return [
    'driver'   => 'mysql',
    'host'     => 'localhost',
    'port'     => 3306,
    'database' => 'competitor_analyzer',
    'username' => 'db_user',
    'password' => 'CHANGE_ME',
];
