//! Runs the shared storage contract suite against both SQLite variants and against the span
//! decorator (`anvil_storage::traced`) over SQLite.

mod support;

mod memory {
    anvil_storage::storage_contract_tests!(crate::support::sqlite_memory);
}

mod file {
    anvil_storage::storage_contract_tests!(crate::support::sqlite_file);
}

mod traced {
    anvil_storage::storage_contract_tests!(crate::support::sqlite_traced);
}
