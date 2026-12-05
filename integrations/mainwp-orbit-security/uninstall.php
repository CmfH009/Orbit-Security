<?php
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
// SPDX-FileCopyrightText: 2026 Carson (CmfH009)
/**
 * Uninstall cleanup for Orbit Security for MainWP.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

delete_option( 'orbit_security_mainwp_settings' );
