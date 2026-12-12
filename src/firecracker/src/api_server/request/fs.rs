// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use vmm::logger::{IncMetric, METRICS};
use vmm::rpc_interface::VmmAction;
use vmm::vmm_config::fs::FsConfig;

use super::super::parsed_request::{ParsedRequest, RequestError, checked_id};
use super::{Body, StatusCode};

pub(crate) fn parse_put_fs(
    body: &Body,
    id_from_path: Option<&str>,
) -> Result<ParsedRequest, RequestError> {
    METRICS.put_api_requests.fs_count.inc();
    let Some(id) = id_from_path else {
        METRICS.put_api_requests.fs_fails.inc();
        return Err(RequestError::EmptyID);
    };
    let id = checked_id(id).inspect_err(|_| {
        METRICS.put_api_requests.fs_fails.inc();
    })?;
    let config = serde_json::from_slice::<FsConfig>(body.raw()).inspect_err(|_| {
        METRICS.put_api_requests.fs_fails.inc();
    })?;
    if id != config.fs_id {
        METRICS.put_api_requests.fs_fails.inc();
        return Err(RequestError::Generic(
            StatusCode::BadRequest,
            "The id from the path does not match the id from the body!".to_string(),
        ));
    }
    Ok(ParsedRequest::new_sync(VmmAction::InsertFsDevice(config)))
}
