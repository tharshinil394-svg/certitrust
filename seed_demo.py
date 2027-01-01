"""Sample seeding is disabled in production to prevent dummy records in certitrust.db."""

if __name__ == "__main__":
    raise SystemExit(
        "Demo data seeding is disabled in production. Upload real participants via /admin/generate or /admin/participants."
    )
