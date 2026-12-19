/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::slice;

use dom_struct::dom_struct;
use js::context::{JSContext, NoGC};
use js::realm::CurrentRealm;
use js::rust::{HandleObject, HandleValue};
use malloc_size_of_derive::MallocSizeOf;
use precis_profiles::OpaqueString;
use precis_profiles::precis_core::profile::PrecisFastInvocation;
use rustc_hash::FxHashMap;
use script_bindings::cell::DomRefCell;
use script_bindings::domstring::TracedDOMString;
use script_bindings::reflector::reflect_weak_referenceable_dom_object_with_proto;
use servo_media::ServoMedia;
use servo_media::streams::MediaStreamType;
use servo_media::streams::registry::MediaStreamId;
use servo_media::webrtc::{
    BundlePolicy, DataChannelEvent, DataChannelId, DataChannelState, GatheringState, IceCandidate,
    IceConnectionState, SdpType, SessionDescription, SignalingState, WebRtcController,
    WebRtcSignaller,
};
use servo_url::ServoUrl;

use crate::conversions::Convert;
use crate::dom::bindings::codegen::Bindings::RTCDataChannelBinding::RTCDataChannelInit;
use crate::dom::bindings::codegen::Bindings::RTCIceCandidateBinding::RTCIceCandidateInit;
use crate::dom::bindings::codegen::Bindings::RTCPeerConnectionBinding::{
    RTCAnswerOptions, RTCBundlePolicy, RTCConfiguration, RTCIceConnectionState,
    RTCIceGatheringState, RTCOfferOptions, RTCPeerConnectionMethods, RTCRtpTransceiverInit,
    RTCSignalingState,
};
use crate::dom::bindings::codegen::Bindings::RTCSessionDescriptionBinding::{
    RTCSdpType, RTCSessionDescriptionInit, RTCLocalSessionDescriptionInit,
};
use crate::dom::bindings::codegen::UnionTypes::{MediaStreamTrackOrString, StringOrStringSequence};
use crate::dom::bindings::error::{Error, ErrorResult, Fallible};
use crate::dom::bindings::inheritance::Castable;
use crate::dom::bindings::refcounted::{Trusted, TrustedPromise};
use crate::dom::bindings::reflector::DomGlobal;
use crate::dom::bindings::root::{Dom, DomRoot, MutNullableDom};
use crate::dom::bindings::str::{DOMString, USVString};
use crate::dom::event::{Event, EventBubbles, EventCancelable};
use crate::dom::eventtarget::EventTarget;
use crate::dom::globalscope::GlobalScope;
use crate::dom::mediastream::MediaStream;
use crate::dom::mediastreamtrack::MediaStreamTrack;
use crate::dom::promise::promisenativehandler::{Callback, PromiseNativeHandler};
use crate::dom::rtcdatachannel::RTCDataChannel;
use crate::dom::rtcdatachannelevent::RTCDataChannelEvent;
use crate::dom::rtcicecandidate::RTCIceCandidate;
use crate::dom::rtcpeerconnectioniceevent::RTCPeerConnectionIceEvent;
use crate::dom::rtcrtptransceiver::RTCRtpTransceiver;
use crate::dom::rtcsessiondescription::RTCSessionDescription;
use crate::dom::rtctrackevent::RTCTrackEvent;
use crate::dom::window::Window;
use crate::dom::{Promise, RootedPromise, TracedPromise};
use crate::realms::enter_auto_realm;
use crate::tasks::task_source::SendableTaskSource;

#[dom_struct]
pub(crate) struct RTCPeerConnection {
    eventtarget: EventTarget,
    #[no_trace]
    controller: DomRefCell<Option<WebRtcController>>,
    closed: Cell<bool>,
    // Helps track state changes between the time createOffer/createAnswer
    // is called and resolved
    offer_answer_generation: Cell<u32>,
    offer_promises: DomRefCell<Vec<TracedPromise>>,
    answer_promises: DomRefCell<Vec<TracedPromise>>,
    local_description: MutNullableDom<RTCSessionDescription>,
    remote_description: MutNullableDom<RTCSessionDescription>,
    gathering_state: Cell<RTCIceGatheringState>,
    ice_connection_state: Cell<RTCIceConnectionState>,
    // signaling_state: Cell<RTCSignalingState>,
    data_channels: DomRefCell<FxHashMap<DataChannelId, Dom<RTCDataChannel>>>,

    // Internal Slots:
    //
    // document_origin
    configuration: DomRefCell<Option<RTCConfiguration>>,
    is_closed: Cell<bool>,
    negotiation_needed: Cell<bool>,
    // sctp_transport
    // last_stable_state_sctp_transport
    // data_channels
    operations: DomRefCell<VecDeque<ChainedOperation>>,
    update_negotiation_needed_flag_on_empty_chain: Cell<bool>,
    last_created_offer: DomRefCell<TracedDOMString>,
    last_created_answer: DomRefCell<TracedDOMString>,
    // early_candidates
    signaling_state: Cell<RTCSignalingState>,
    // iceconnection_state
    // icegathering_state
    // connection_state
    pending_local_description: MutNullableDom<RTCSessionDescription>,
    current_local_description: MutNullableDom<RTCSessionDescription>,
    pending_remote_description: MutNullableDom<RTCSessionDescription>,
    current_remote_description: MutNullableDom<RTCSessionDescription>,
    // local_ice_credentials_to_replace
}

struct RTCSignaller {
    trusted: Trusted<RTCPeerConnection>,
    task_source: SendableTaskSource,
}

impl WebRtcSignaller for RTCSignaller {
    fn on_ice_candidate(&self, _: &WebRtcController, candidate: IceCandidate) {
        let this = self.trusted.clone();
        self.task_source.queue(task!(on_ice_candidate: move |cx| {
            let this = this.root();
            this.on_ice_candidate(cx, candidate);
        }));
    }

    fn on_negotiation_needed(&self, _: &WebRtcController) {
        let this = self.trusted.clone();
        self.task_source
            .queue(task!(on_negotiation_needed: move |cx| {
                let this = this.root();
                this.on_negotiation_needed(cx);
            }));
    }

    fn update_gathering_state(&self, state: GatheringState) {
        let this = self.trusted.clone();
        self.task_source
            .queue(task!(update_gathering_state: move |cx| {
                let this = this.root();
                this.update_gathering_state(cx, state);
            }));
    }

    fn update_ice_connection_state(&self, state: IceConnectionState) {
        let this = self.trusted.clone();
        self.task_source
            .queue(task!(update_ice_connection_state: move |cx| {
                let this = this.root();
                this.update_ice_connection_state(cx, state);
            }));
    }

    fn update_signaling_state(&self, state: SignalingState) {
        let this = self.trusted.clone();
        self.task_source
            .queue(task!(update_signaling_state: move |cx| {
                let this = this.root();
                this.update_signaling_state(cx, state);
            }));
    }

    fn on_add_stream(&self, id: &MediaStreamId, ty: MediaStreamType) {
        let this = self.trusted.clone();
        let id = *id;
        self.task_source.queue(task!(on_add_stream: move |cx| {
            let this = this.root();
            this.on_add_stream(cx, id, ty, );
        }));
    }

    fn on_data_channel_event(
        &self,
        channel: DataChannelId,
        event: DataChannelEvent,
        _: &WebRtcController,
    ) {
        // XXX(ferjm) get label and options from channel properties.
        let this = self.trusted.clone();
        self.task_source
            .queue(task!(on_data_channel_event: move |cx| {
                let this = this.root();
                let global = this.global();
                let mut realm = enter_auto_realm(cx, &*global);
                this.on_data_channel_event(&mut realm.current_realm(), channel, event);
            }));
    }

    fn close(&self) {
        // do nothing
    }
}

impl RTCPeerConnection {
    pub(crate) fn new_inherited() -> RTCPeerConnection {
        RTCPeerConnection {
            eventtarget: EventTarget::new_inherited(),
            controller: DomRefCell::new(None),
            closed: Cell::new(false),
            offer_answer_generation: Cell::new(0),
            offer_promises: DomRefCell::new(vec![]),
            answer_promises: DomRefCell::new(vec![]),
            local_description: Default::default(),
            remote_description: Default::default(),
            gathering_state: Cell::new(RTCIceGatheringState::New),
            ice_connection_state: Cell::new(RTCIceConnectionState::New),
            // signaling_state: Cell::new(RTCSignalingState::Stable),
            data_channels: DomRefCell::new(FxHashMap::default()),

            configuration: Default::default(),
            is_closed: Cell::new(false),
            negotiation_needed: Cell::new(false),
            operations: Default::default(),
            update_negotiation_needed_flag_on_empty_chain: Cell::new(false),
            last_created_offer: Default::default(),
            last_created_answer: Default::default(),
            signaling_state: Cell::new(RTCSignalingState::Stable),
            pending_local_description: Default::default(),
            current_local_description: Default::default(),
            pending_remote_description: Default::default(),
            current_remote_description: Default::default(),
        }
    }

    fn new(
        cx: &mut JSContext,
        window: &Window,
        proto: Option<HandleObject>,
    ) -> DomRoot<RTCPeerConnection> {
        let this = reflect_weak_referenceable_dom_object_with_proto(
            cx,
            Rc::new(RTCPeerConnection::new_inherited()),
            window,
            proto,
        );
        let signaller = this.make_signaller();
        *this.controller.safe_borrow_mut(cx) = Some(ServoMedia::get().create_webrtc(signaller));
        // if let Some(ref servers) = config.iceServers &&
        //     let Some(server) = servers.first()
        // {
        //     let server = match server.urls {
        //         StringOrStringSequence::String(ref s) => Some(s.clone()),
        //         StringOrStringSequence::StringSequence(ref s) => s.first().cloned(),
        //     };
        //     if let Some(server) = server {
        //         let policy = match config.bundlePolicy {
        //             RTCBundlePolicy::Balanced => BundlePolicy::Balanced,
        //             RTCBundlePolicy::Max_compat => BundlePolicy::MaxCompat,
        //             RTCBundlePolicy::Max_bundle => BundlePolicy::MaxBundle,
        //         };
        //         this.controller
        //             .borrow()
        //             .as_ref()
        //             .unwrap()
        //             .configure(String::from(server), policy);
        //     }
        // }
        this
    }

    /// <https://w3c.github.io/webrtc-pc/#chain-an-asynchronous-operation>
    fn chain_operation(&self, cx: &mut CurrentRealm, operation: Operation) -> RootedPromise {
        // Step 1. Let connection be the RTCPeerConnection object.

        // Step 2. If connection.[[IsClosed]] is true, return a promise rejected with a newly
        // created InvalidStateError.
        if self.is_closed.get() {
            let promise = Promise::new_in_realm(cx);
            promise.reject_error(cx, Error::InvalidState(Some("Connection is closed".into())));
            return promise;
        }

        // Step 3. Let operation be the operation to be chained.

        // Step 4. Let p be a new promise.
        let promise = Promise::new_in_realm(cx);

        // Prepare and append promise handler for p, which performs Step 7.4.
        rooted!(&in(cx) let mut chained_promise_fulfillment_handler =
            Some(ChainedPromiseHandler {
                connection: Dom::from_ref(self),
            })
        );
        rooted!(&in(cx) let mut chained_promise_rejection_handler =
            Some(ChainedPromiseHandler {
                connection: Dom::from_ref(self),
            })
        );
        let chained_promise_handler = PromiseNativeHandler::new(
            cx,
            &self.global(),
            chained_promise_fulfillment_handler.take().map(|handler| Box::new(handler) as Box<_>),
            chained_promise_rejection_handler.take().map(|handler| Box::new(handler) as Box<_>),
        );
        promise.append_native_handler(cx, &chained_promise_handler);

        // Prepare promise handler for the promise returned by the operation, which performs Step
        // 7.1 - 7.3.
        rooted!(&in(cx) let mut operation_promise_fulfillment_handler =
            Some(OperationPromiseFulfillmentHandler {
                connection: Dom::from_ref(self),
                promise: promise.to_traced(),
            })
        );
        rooted!(&in(cx) let mut operation_promise_rejection_handler =
            Some(OperationPromiseRejectionHandler {
                connection: Dom::from_ref(self),
                promise: promise.to_traced(),
            })
        );
        let operation_promise_handler = PromiseNativeHandler::new(
            cx,
            &self.global(),
            operation_promise_fulfillment_handler.take().map(|handler| Box::new(handler) as Box<_>),
            operation_promise_rejection_handler.take().map(|handler| Box::new(handler) as Box<_>),
        );

        // Step 5. Append operation to [[Operations]].
        self.operations
            .safe_borrow_mut(cx.no_gc())
            .push_back(ChainedOperation {
                connection: Dom::from_ref(self),
                promise: promise.to_traced(),
                operation: operation,
                promise_handler: Dom::from_ref(&operation_promise_handler),
            });

        // Step 6. If the length of [[Operations]] is exactly 1, execute operation.
        let first_and_only_operation = {
            let operations = self.operations.borrow();
            if operations.len() == 1 {
                operations.front().map(|operation| operation.root(cx))
            } else {
                None
            }
        };
        if let Some(operation) = first_and_only_operation {
            operation.execute(cx);
        }

        // Step 7 is implemented as OperationPromiseFulfillmentHandler,
        // OperationPromiseRejectionHandler and ChainedPromiseHandler.

        // Step 8. Return p.
        promise
    }

    /// <https://w3c.github.io/webrtc-pc/#set-local-description>
    fn set_local_session_description(
        &self,
        cx: &mut CurrentRealm,
        description: &RTCSessionDescriptionInit,
        returned_promise: Option<&TracedPromise>,
        promise_handler: Option<&PromiseNativeHandler>,
    ) -> RootedPromise {
        // To set a local session description description on an RTCPeerConnection object connection,
        // set the session description description on connection with the additional value false.
        self.set_session_description(cx, description, false, returned_promise, promise_handler)
    }

    /// <https://w3c.github.io/webrtc-pc/#set-remote-description>
    fn set_remote_session_description(
        &self,
        cx: &mut CurrentRealm,
        description: &RTCSessionDescriptionInit,
        returned_promise: Option<&TracedPromise>,
        promise_handler: Option<&PromiseNativeHandler>,
    ) -> RootedPromise {
        // To set a remote session description description on an RTCPeerConnection object
        // connection, set the session description description on connection with the additional
        // value true.
        self.set_session_description(cx, description, true, returned_promise, promise_handler)
    }

    /// <https://w3c.github.io/webrtc-pc/#set-description>
    ///
    /// When the `returned_promise` argument is set to `None`, this function creates and returns a
    /// new promise, as described in <https://w3c.github.io/webrtc-pc/#set-description>.
    /// However, when this function is called in an asynchronous step, and you want to get the
    /// returned promise before the function actually run, you can create a promise by yourself, and
    /// provide it to the function via the `returned_promise` argument. Then, the function use the
    /// provided promise, insteaa of creating a new promise.
    ///
    /// You can provide a [`PromiseNativeHandler`] via the `promise_handler` argument to set up a
    /// fulfillment step and/or a rejection step for the returned promise.
    fn set_session_description(
        &self,
        cx: &mut CurrentRealm,
        description: &RTCSessionDescriptionInit,
        remote: bool,
        returned_promise: Option<&TracedPromise>,
        promise_handler: Option<&PromiseNativeHandler>,
    ) -> RootedPromise {
        // Step 1. Let p be a new promise.
        //
        // NOTE:
        // - If `returned_promise` is provided, set p to `returned_promise`, instead of creating a
        //   new promise.
        // - If `promise_handler` is provided, append the `promise_handler` to p.
        let promise = returned_promise
            .map(|traced_promise| traced_promise.root(cx))
            .unwrap_or(Promise::new_in_realm(cx));
        if let Some(promise_handler) = promise_handler {
            promise.append_native_handler(cx, promise_handler);
        }

        // Step 2. If description.type is "rollback" and connection.[[SignalingState]] is either
        // "stable", "have-local-pranswer", or "have-remote-pranswer", then reject p with a newly
        // created InvalidStateError and abort these steps.
        if description.type_ == RTCSdpType::Rollback &&
            matches!(self.signaling_state.get(),
                RTCSignalingState::Stable |
                RTCSignalingState::Have_local_pranswer |
                RTCSignalingState::Have_remote_pranswer)
        {
            promise.reject_error(cx, Error::InvalidState(Some(concat!(
                r#"The description.type is "rollback" and connection.[[SignalingState]] is "#,
                r#"either "stable", "have-local-pranswer", or "have-remote-pranswer""#
            ).into())));
        }

        // TODO:
        // Step 3. Let jsepSetOfTransceivers be a shallow copy of connection's set of transceivers.

        // Prepare the callback function for Step 4.5.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::from(&promise);
        let networking_task_source = self
            .global()
            .task_manager()
            .networking_task_source()
            .to_sendable();
        let failure_callback = Box::new(move || {
            networking_task_source.queue(task!(set_session_description_failure: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);

                // Step 4.5.1. If connection.[[IsClosed]] is true, then abort these steps.
                if connection.is_closed.get() {
                    return;
                }

                // TODO: Step 4.5.2 to 4.5.6

                // Step 4.5.7. For all other errors, reject p with a newly created OperationError.
                promise.reject_error(cx, Error::Operation(Some(
                    "Failed to apply the session description".into()
                )));
            }));
        });

        // Prepare the callback function for Step 4.6.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::from(&promise);
        let networking_task_source = self
            .global()
            .task_manager()
            .networking_task_source()
            .to_sendable();
        let success_callback = Box::new(move || {
            networking_task_source.queue(task!(set_session_description_success: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);

                // Step 4.6.1. If connection.[[IsClosed]] is true, then abort these steps.
                if connection.is_closed.get() {
                    return;
                }

                // TODO: Step 4.6.2 to 4.6.14

                // Step 4.6.15. If connection.[[SignalingState]] changed above, fire an event named
                // signalingstatechange at connection.
                // FIXME: For now, we unconditionally fire the event.
                connection.upcast::<EventTarget>().fire_event(cx, atom!("signalingstatechange"));

                // TODO: Step 4.6.16 to 4.6.20

                // Step 4.6.21. Resolve p with undefined.
                promise.resolve_native(cx, &());
            }));
        });

        // Step 4. In parallel, start the process to apply description as described in [RFC9429]
        // (section 5.5. and section 5.6.), with these additional restrictions.
        //
        // TODO: Step 4.1 to 4.4
        // TODO: failure_callback for set_local_description
        let description = SessionDescription {
            sdp: description.sdp.clone().into(),
            type_: match description.type_ {
                RTCSdpType::Offer => SdpType::Offer,
                RTCSdpType::Pranswer => SdpType::Pranswer,
                RTCSdpType::Answer => SdpType::Answer,
                RTCSdpType::Rollback => SdpType::Rollback,
            },
        };
        if !remote {
            let _ = self.controller
                .safe_borrow_mut(cx)
                .as_ref()
                .expect("RTCPeerConnection should have a WebRtcController")
                .set_local_description(
                    description,
                    failure_callback,
                    success_callback,
                );
        } else {
            let _ = self.controller
                .safe_borrow_mut(cx)
                .as_ref()
                .expect("RTCPeerConnection should have a WebRtcController")
                .set_remote_description(
                    description,
                    failure_callback,
                    success_callback,
                );
        }

        // Step 5. Return p.
        promise
    }

    /// <https://w3c.github.io/webrtc-pc/#set-the-configuration>
    fn set_configuration(&self, cx: &mut JSContext, configuration: &RTCConfiguration) -> ErrorResult {
        // Step 1. Let connection be the target RTCPeerConnection object.
        let mut configuration = configuration.clone();

        // Step 2. Let oldConfig be connection.[[Configuration]].
        // Step 3. If oldConfig is not null, run the following steps, and if any of them fail, throw
        // an InvalidModificationError:
        if let Some(old_config) = &*self.configuration.borrow() {
            // TODO:
            // Step 3.1. If the length of configuration.certificates is different from the length of
            // oldConfig.certificates, fail.
            // Step 3.2. Let index be 0.
            // Step 3.3. While index is less than the length of configuration.certificates, run the
            // following steps:
            // Step 3.3.1. If the ECMAScript object represented by the value of
            // configuration.certificates at index is not the same as the ECMAScript object
            // represented by the value of oldConfig.certificates at index, then fail.
            // Step 3.3.2. Increment index by 1.

            // Step 3.4. If the value of configuration.bundlePolicy differs from
            // oldConfig.bundlePolicy, then fail.
            if configuration.bundlePolicy != old_config.bundlePolicy {
                return Err(Error::InvalidModification(Some(
                    "Invalid modification of bundlePolicy".into()
                )));
            }

            // Step 3.5. If the value of configuration.rtcpMuxPolicy differs from
            // oldConfig.rtcpMuxPolicy, then fail.
            if configuration.rtcpMuxPolicy != old_config.rtcpMuxPolicy {
                return Err(Error::InvalidModification(Some(
                    "Invalid modification of rtcpMuxPolicy".into()
                )));
            }

            // FIXME: Track whether setLocalDescription has already been called.
            // Step 3.6. If the value of configuration.iceCandidatePoolSize differs from
            // oldConfig.iceCandidatePoolSize, and setLocalDescription has already been called, then
            // fail.
            if configuration.iceCandidatePoolSize != old_config.iceCandidatePoolSize {
                return Err(Error::InvalidModification(Some(
                    "Invalid modification of iceCandidatePoolSize".into()
                )));
            }
        }

        // Step 4. Let iceServers be configuration.iceServers.
        let ice_servers = &mut configuration.iceServers;

        // TODO:
        // Step 5. Truncate iceServers to the maximum number of supported elements.

        // Step 6. For each server in iceServers, run the following steps:
        for server in ice_servers {
            // Step 6.1. Let urls be server.urls.
            let urls = &mut server.urls;

            // Step 6.2. If urls is a string, set urls to a list consisting of just that string.
            if let StringOrStringSequence::String(url) = urls {
                *urls = StringOrStringSequence::StringSequence(vec![std::mem::take(url)]);
            }

            // Step 6.3. If urls is empty, throw a "SyntaxError" DOMException.
            if let StringOrStringSequence::StringSequence(urls) = urls && urls.is_empty() {
                return Err(Error::Syntax(Some(
                    "An ICE server has empty url list".into(),
                )));
            }

            // Step 6.4. For each url in urls, run the validate an ICE server URL algorithm on url.
            let StringOrStringSequence::StringSequence(urls) = urls else {
                unreachable!("Guaranteed by Step 6.2");
            };
            for url in urls {
                validate_ice_server_url(
                    &url.str(),
                    server
                        .username
                        .as_ref()
                        .map(|username| username.str())
                        .as_deref(),
                    server
                        .credential
                        .as_ref()
                        .map(|username| username.str())
                        .as_deref(),
                )?;
            }
        }

        // TODO:
        // Step 7. Set the ICE Agent's ICE transports setting to the value of
        // configuration.iceTransportPolicy. As defined in [RFC9429] (section 4.1.18.), if the new
        // ICE transports setting changes the existing setting, no action will be taken until the
        // next gathering phase. If a script wants this to happen immediately, it should do an ICE
        // restart.
        //
        // Step 8. Set the ICE Agent's prefetched ICE candidate pool size as defined in [RFC9429]
        // (section 3.5.4. and section 4.1.1.) to the value of configuration.iceCandidatePoolSize.
        // If the new ICE candidate pool size changes the existing setting, this may result in
        // immediate gathering of new pooled candidates, or discarding of existing pooled
        // candidates, as defined in [RFC9429] (section 4.1.18.).
        //
        // Step 9. Set the ICE Agent's ICE servers list to iceServers.
        // As defined in [RFC9429] (section 4.1.18.), if a new list of servers replaces the ICE
        // Agent's existing ICE servers list, no action will be taken until the next gathering
        // phase. If a script wants this to happen immediately, it should do an ICE restart.
        // However, if the ICE candidate pool has a nonzero size, any existing pooled candidates
        // will be discarded, and new candidates will be gathered from the new servers.

        // Step 10. Store configuration in the [[Configuration]] internal slot.
        *self.configuration.safe_borrow_mut(cx.no_gc()) = Some(configuration);

        Ok(())
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-creating-an-offer>
    fn create_offer(&self, cx: &mut CurrentRealm, promise_handler: &PromiseNativeHandler) -> RootedPromise {
        // Step 1. If connection.[[SignalingState]] is neither "stable" nor "have-local-offer",
        // return a promise rejected with a newly created InvalidStateError.
        if !matches!(
            self.signaling_state.get(),
            RTCSignalingState::Stable | RTCSignalingState::Have_local_offer
        ) {
            let promise = Promise::new_in_realm(cx);
            promise.append_native_handler(cx, promise_handler);
            promise.reject_error(cx,Error::InvalidState(Some(
                r#"The connection.[[SignalingState]] is neither "stable" nor "have-local-offer""#
                    .into()
            )));
            return promise;
        }

        // Step 2. Let p be a new promise.
        let promise = Promise::new_in_realm(cx);
        promise.append_native_handler(cx, promise_handler);

        // Step 3. In parallel, begin the in-parallel steps to create an offer given connection and
        // p.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::new(&promise);
        self.global()
            .task_manager()
            .networking_task_source()
            .queue(task!(create_offer_in_parallel: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);
                connection.create_offer_in_parallel(cx, promise);
            }));

        // Step 4. Return p.
        promise
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-in-parallel-steps-to-create-an-offer>
    fn create_offer_in_parallel(&self, cx: &mut JSContext, promise: RootedPromise) {
        // TODO:
        // Step 1. If connection was not constructed with a set of certificates, and one has not yet
        // been generated, wait for it to be generated.
        // Step 2. Inspect the offerer's system state to determine the currently available resources
        // as necessary for generating the offer, as described in [RFC9429] (section 4.1.8.).
        // Step 3. If this inspection failed for any reason, reject p with a newly created
        // OperationError and abort these steps.

        // Step 4. Queue a task that runs the final steps to create an offer given connection and p.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::new(&promise);
        self.global()
            .task_manager()
            .networking_task_source()
            .queue(task!(create_offer_final: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);
                connection.create_offer_final(cx, promise);
            }));
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-final-steps-to-create-an-offer>
    fn create_offer_final(&self, cx: &mut JSContext, promise: RootedPromise) {
        // Step 1. If connection.[[IsClosed]] is true, then abort these steps.
        if self.is_closed.get() {
            return;
        }

        // TODO:
        // Step 2. If connection was modified in such a way that additional inspection of the
        // offerer's system state is necessary, then in parallel begin the in-parallel steps to
        // create an offer again, given connection and p, and abort these steps.

        // Step 3. Given the information that was obtained from previous inspection, the current
        // state of connection and its RTCRtpTransceivers, generate an SDP offer, sdpString, as
        // described in [RFC9429] (section 5.2.).
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::from(&promise);
        let networking_task_source = self
            .global()
            .task_manager()
            .networking_task_source()
            .to_sendable();
        self.controller
            .safe_borrow_mut(cx)
            .as_ref()
            .expect("RTCPeerConnection should have a WebRtcController")
            .create_offer(Box::new(move |session_description| {
                networking_task_source.queue(task!(created_offer: move |cx| {
                    let connection = trusted_connection.root();
                    let promise = trusted_promise.root(cx);

                    // TODO: Sub-steps of Step 3.

                    // Step 4. Let offer be a newly created RTCSessionDescriptionInit dictionary
                    // with its type member initialized to the string "offer" and its sdp member
                    // initialized to sdpString.
                    let offer = RTCSessionDescriptionInit {
                        type_: RTCSdpType::Offer,
                        sdp: session_description.sdp.clone().into(),
                    };

                    // Step 5. Set the [[LastCreatedOffer]] internal slot to sdpString.
                    {
                        let mut last_created_offer = connection.last_created_offer.safe_borrow_mut(cx);
                        *last_created_offer = session_description.sdp.into();
                    }

                    // Step 6. Resolve p with offer.
                    promise.resolve_native(cx, &offer);
                }))
            }));
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-creating-an-answer>
    fn create_answer(&self, cx: &mut CurrentRealm, promise_handler: &PromiseNativeHandler) -> RootedPromise {
        // Step 1. If connection.[[SignalingState]] is neither "have-remote-offer" nor
        // "have-local-pranswer", return a promise rejected with a newly created InvalidStateError.
        if !matches!(
            self.signaling_state.get(),
            RTCSignalingState::Have_remote_offer | RTCSignalingState::Have_local_pranswer
        ) {
            let promise = Promise::new_in_realm(cx);
            promise.append_native_handler(cx, promise_handler);
            promise.reject_error(cx, Error::InvalidState(Some(
                "The connection.[[SignalingState]] is neither \"Have_remote_offer\" nor \
                    \"have-local-pranswer\"".into()
            )));
            return promise;
        }

        // Step 2. Let p be a new promise.
        let promise = Promise::new_in_realm(cx);
        promise.append_native_handler(cx, promise_handler);

        // Step 3. In parallel, begin the in-parallel steps to create an answer given connection and
        // p.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::new(&promise);
        self.global()
            .task_manager()
            .networking_task_source()
            .queue(task!(create_answer_in_parallel: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);
                connection.create_answer_in_parallel(cx, promise);
            }));

        // Step 4. Return p.
        promise
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-in-parallel-steps-to-create-an-answer>
    fn create_answer_in_parallel(&self, cx: &mut JSContext, promise: RootedPromise) {
        // TODO:
        // Step 1. If connection was not constructed with a set of certificates, and one has not yet
        // been generated, wait for it to be generated.
        // Step 2. Inspect the answerer's system state to determine the currently available
        // resources as necessary for generating the answer, as described in [RFC9429] (section
        // 4.1.9.).
        // Step 3. If this inspection failed for any reason, reject p with a newly created
        // OperationError and abort these steps.

        // Step 4. Queue a task that runs the final steps to create an answer given p.
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::new(&promise);
        self.global()
            .task_manager()
            .networking_task_source()
            .queue(task!(create_answer_final: move |cx| {
                let connection = trusted_connection.root();
                let promise = trusted_promise.root(cx);
                connection.create_answer_final(cx, promise);
            }));
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-final-steps-to-create-an-answer>
    fn create_answer_final(&self, cx: &mut JSContext, promise: RootedPromise) {
        // Step 1. If connection.[[IsClosed]] is true, then abort these steps.
        if self.is_closed.get() {
            return;
        }

        // TODO:
        // Step 2. If connection was modified in such a way that additional inspection of the
        // answerer's system state is necessary, then in parallel begin the in-parallel steps to
        // create an answer again given connection and p, and abort these steps.

        // Step 3. Given the information that was obtained from previous inspection and the current
        // state of connection and its RTCRtpTransceivers, generate an SDP answer, sdpString, as
        // described in [RFC9429] (section 5.3.).
        let trusted_connection = Trusted::new(self);
        let trusted_promise = TrustedPromise::from(&promise);
        let networking_task_source = self
            .global()
            .task_manager()
            .networking_task_source()
            .to_sendable();
        self.controller
            .safe_borrow_mut(cx)
            .as_ref()
            .expect("RTCPeerConnection should have a WebRtcController")
            .create_answer(Box::new(move |session_description| {
                networking_task_source.queue(task!(created_answer: move |cx| {
                    let connection = trusted_connection.root();
                    let promise = trusted_promise.root(cx);

                    // TODO: Sub-steps of Step 3.

                    // Step 4. Let answer be a newly created RTCSessionDescriptionInit dictionary
                    // with its type member initialized to the string "answer" and its sdp member
                    // initialized to sdpString.
                    // FIXME: Do we need the whole session_description, or just sdpString?
                    let answer = RTCSessionDescriptionInit {
                        type_: RTCSdpType::Answer,
                        sdp: session_description.sdp.clone().into(),
                    };

                    // Step 5. Set the [[LastCreatedAnswer]] internal slot to sdpString.
                    {
                        let mut last_created_answer = connection.last_created_answer.safe_borrow_mut(cx);
                        *last_created_answer = session_description.sdp.into();
                    }

                    // Step 6. Resolve p with answer.
                    promise.resolve_native(cx, &answer);
                }))
            }));
    }

    pub(crate) fn get_webrtc_controller(&self) -> &DomRefCell<Option<WebRtcController>> {
        &self.controller
    }

    fn make_signaller(&self) -> Box<dyn WebRtcSignaller> {
        let trusted = Trusted::new(self);
        Box::new(RTCSignaller {
            trusted,
            task_source: self.global().task_manager().networking_task_source().into(),
        })
    }

    fn on_ice_candidate(&self, cx: &mut JSContext, candidate: IceCandidate) {
        if self.closed.get() {
            return;
        }
        let candidate = RTCIceCandidate::new(
            cx,
            self.global().as_window(),
            candidate.candidate.into(),
            None,
            Some(candidate.sdp_mline_index as u16),
            None,
        );
        let event = RTCPeerConnectionIceEvent::new(
            cx,
            self.global().as_window(),
            atom!("icecandidate"),
            Some(&candidate),
            None,
            true,
        );
        event.upcast::<Event>().fire(cx, self.upcast());
    }

    fn on_negotiation_needed(&self, cx: &mut JSContext) {
        if self.closed.get() {
            return;
        }
        let event = Event::new(
            cx,
            &self.global(),
            atom!("negotiationneeded"),
            EventBubbles::DoesNotBubble,
            EventCancelable::NotCancelable,
        );
        event.upcast::<Event>().fire(cx, self.upcast());
    }

    fn on_add_stream(&self, cx: &mut JSContext, id: MediaStreamId, ty: MediaStreamType) {
        if self.closed.get() {
            return;
        }
        let track = MediaStreamTrack::new(cx, &self.global(), id, ty);
        let event = RTCTrackEvent::new(
            cx,
            self.global().as_window(),
            atom!("track"),
            false,
            false,
            &track,
        );
        event.upcast::<Event>().fire(cx, self.upcast());
    }

    fn on_data_channel_event(
        &self,
        cx: &mut CurrentRealm,
        channel_id: DataChannelId,
        event: DataChannelEvent,
    ) {
        if self.closed.get() {
            return;
        }

        match event {
            DataChannelEvent::NewChannel => {
                let channel = RTCDataChannel::new(
                    cx,
                    &self.global(),
                    self,
                    USVString::from(String::new()),
                    &RTCDataChannelInit::empty(),
                    Some(channel_id),
                );

                let event = RTCDataChannelEvent::new(
                    cx,
                    self.global().as_window(),
                    atom!("datachannel"),
                    false,
                    false,
                    &channel,
                );
                event.upcast::<Event>().fire(cx, self.upcast());
            },
            _ => {
                let channel: DomRoot<RTCDataChannel> =
                    if let Some(channel) = self.data_channels.borrow().get(&channel_id) {
                        DomRoot::from_ref(&**channel)
                    } else {
                        warn!(
                            "Got an event for an unregistered data channel {:?}",
                            channel_id
                        );
                        return;
                    };

                match event {
                    DataChannelEvent::Open => channel.on_open(cx),
                    DataChannelEvent::Close => channel.on_close(cx),
                    DataChannelEvent::Error(error) => channel.on_error(cx, error),
                    DataChannelEvent::OnMessage(message) => channel.on_message(cx, message),
                    DataChannelEvent::StateChange(state) => channel.on_state_change(cx, state),
                    DataChannelEvent::NewChannel => unreachable!(),
                }
            },
        };
    }

    pub(crate) fn register_data_channel(&self, id: DataChannelId, channel: &RTCDataChannel) {
        if self
            .data_channels
            .borrow_mut()
            .insert(id, Dom::from_ref(channel))
            .is_some()
        {
            warn!("Data channel already registered {:?}", id);
        }
    }

    pub(crate) fn unregister_data_channel(&self, id: &DataChannelId) {
        self.data_channels.borrow_mut().remove(id);
    }

    /// <https://www.w3.org/TR/webrtc/#update-ice-gathering-state>
    fn update_gathering_state(&self, cx: &mut JSContext, state: GatheringState) {
        // step 1
        if self.closed.get() {
            return;
        }

        // step 2 (state derivation already done by gstreamer)
        let state: RTCIceGatheringState = state.convert();

        // step 3
        if state == self.gathering_state.get() {
            return;
        }

        // step 4
        self.gathering_state.set(state);

        // step 5
        let event = Event::new(
            cx,
            &self.global(),
            atom!("icegatheringstatechange"),
            EventBubbles::DoesNotBubble,
            EventCancelable::NotCancelable,
        );
        event.upcast::<Event>().fire(cx, self.upcast());

        // step 6
        if state == RTCIceGatheringState::Complete {
            let event = RTCPeerConnectionIceEvent::new(
                cx,
                self.global().as_window(),
                atom!("icecandidate"),
                None,
                None,
                true,
            );
            event.upcast::<Event>().fire(cx, self.upcast());
        }
    }

    /// <https://www.w3.org/TR/webrtc/#update-ice-connection-state>
    fn update_ice_connection_state(&self, cx: &mut JSContext, state: IceConnectionState) {
        // step 1
        if self.closed.get() {
            return;
        }

        // step 2 (state derivation already done by gstreamer)
        let state: RTCIceConnectionState = state.convert();

        // step 3
        if state == self.ice_connection_state.get() {
            return;
        }

        // step 4
        self.ice_connection_state.set(state);

        // step 5
        let event = Event::new(
            cx,
            &self.global(),
            atom!("iceconnectionstatechange"),
            EventBubbles::DoesNotBubble,
            EventCancelable::NotCancelable,
        );
        event.upcast::<Event>().fire(cx, self.upcast());
    }

    fn update_signaling_state(&self, cx: &mut JSContext, state: SignalingState) {
        if self.closed.get() {
            return;
        }

        let state: RTCSignalingState = state.convert();

        if state == self.signaling_state.get() {
            return;
        }

        self.signaling_state.set(state);

        let event = Event::new(
            cx,
            &self.global(),
            atom!("signalingstatechange"),
            EventBubbles::DoesNotBubble,
            EventCancelable::NotCancelable,
        );
        event.upcast::<Event>().fire(cx, self.upcast());
    }

    // fn create_offer(&self) {
    //     let generation = self.offer_answer_generation.get();
    //     let task_source = self
    //         .global()
    //         .task_manager()
    //         .networking_task_source()
    //         .to_sendable();
    //     let this = Trusted::new(self);
    //     self.controller
    //         .borrow_mut()
    //         .as_ref()
    //         .unwrap()
    //         .create_offer(Box::new(move |desc: SessionDescription| {
    //             task_source.queue(task!(offer_created: move |cx| {
    //                 let this = this.root();
    //                 if this.offer_answer_generation.get() != generation {
    //                     // the state has changed since we last created the offer,
    //                     // create a fresh one
    //                     this.create_offer();
    //                 } else {
    //                     let init: RTCSessionDescriptionInit = desc.convert();
    //                     for promise in this.offer_promises.borrow().iter() {
    //                         promise.resolve_native(cx, &init);
    //                     }
    //                     this.offer_promises.safe_borrow_mut(cx.no_gc()).clear();
    //                 }
    //             }));
    //         }));
    // }

    // fn create_answer(&self) {
    //     let generation = self.offer_answer_generation.get();
    //     let task_source = self
    //         .global()
    //         .task_manager()
    //         .networking_task_source()
    //         .to_sendable();
    //     let this = Trusted::new(self);
    //     self.controller
    //         .borrow_mut()
    //         .as_ref()
    //         .unwrap()
    //         .create_answer(Box::new(move |desc: SessionDescription| {
    //             task_source.queue(task!(answer_created: move |cx| {
    //                 let this = this.root();
    //                 if this.offer_answer_generation.get() != generation {
    //                     // the state has changed since we last created the offer,
    //                     // create a fresh one
    //                     this.create_answer();
    //                 } else {
    //                     let init: RTCSessionDescriptionInit = desc.convert();
    //                     for promise in this.answer_promises.borrow().iter() {
    //                         promise.resolve_native(cx, &init);
    //                     }
    //                     this.answer_promises.safe_borrow_mut(cx.no_gc()).clear();
    //                 }
    //             }));
    //         }));
    // }

    // /// <https://www.rfc-editor.org/info/rfc9429/#section-5.5>
    // /// FIXME: Returned type.
    // fn process_local_description(
    //     &self,
    //     cx: &mut CurrentRealm,
    //     session_description: &RTCSessionDescriptionInit,
    //     _failure_callback: Box<dyn FnOnce() + Send + 'static>,
    //     success_callback: Box<dyn FnOnce() + Send + 'static>,
    // ) -> Result<(), ()> {
    //     // If the description is of type "rollback", follow the processing defined in Section
    //     // 5.7 and skip the processing described in the rest of this section.
    //     if session_description.type_ == RTCSdpType::Rollback {
    //         // TODO: <https://www.rfc-editor.org/info/rfc9429/#section-5.7>
    //         return Ok(());
    //     }
    //
    //     // Otherwise, the type of the SessionDescription is checked against the current state of
    //     // the PeerConnection:
    //     //
    //     //     If the type is "offer", the PeerConnection state MUST be either "stable" or
    //     //     "have-local-offer".
    //     //
    //     //     If the type is "pranswer" or "answer", the PeerConnection state MUST be either
    //     //     "have-remote-offer" or "have-local-pranswer".
    //     //
    //     // If the type is not correct for the current state, processing MUST stop and an error
    //     // MUST be returned.
    //     if session_description.type_ == RTCSdpType::Offer &&
    //         !matches!(self.signaling_state.get(),
    //             RTCSignalingState::Stable | RTCSignalingState::Have_local_offer
    //         )
    //     {
    //         return Err(());
    //     }
    //     if matches!(session_description.type_, RTCSdpType::Pranswer | RTCSdpType::Answer) &&
    //         !matches!(self.signaling_state.get(),
    //             RTCSignalingState::Have_remote_offer | RTCSignalingState::Have_local_pranswer
    //         )
    //     {
    //         return Err(());
    //     }
    //
    //     // The SessionDescription is then checked to ensure that its contents are identical to
    //     // those generated in the last call to createOffer/createAnswer, and thus have not been
    //     // altered, as discussed in Section 5.4; otherwise, processing MUST stop and an error
    //     // MUST be returned.
    //     if session_description.type_ == RTCSdpType::Offer {
    //         if *session_description.sdp != *self.last_created_offer.borrow() {
    //             return Err(());
    //         }
    //     } else if matches!(session_description.type_, RTCSdpType::Answer | RTCSdpType::Pranswer) {
    //         if *session_description.sdp != *self.last_created_answer.borrow() {
    //             return Err(());
    //         }
    //     }
    //
    //     // Next, the SessionDescription is parsed into a data structure, as described in Section
    //     // 5.8 below.
    //     // Finally, the parsed SessionDescription is applied as described in Section 5.9 below.
    //     let session_description = SessionDescription {
    //         sdp: session_description.sdp.clone().into(),
    //         type_: match session_description.type_ {
    //             RTCSdpType::Offer => SdpType::Offer,
    //             RTCSdpType::Pranswer => SdpType::Pranswer,
    //             RTCSdpType::Answer => SdpType::Answer,
    //             RTCSdpType::Rollback => SdpType::Rollback,
    //         },
    //     };
    //     // FIXME: Provide failure_callback to set_local_description
    //     let _ = self.controller
    //         .safe_borrow_mut(cx)
    //         .as_ref()
    //         .expect("RTCPeerConnection should have a WebRtcController")
    //         .set_local_description(
    //             session_description,
    //             success_callback,
    //         );
    //
    //     Ok(())
    // }
    //
    // /// <https://www.rfc-editor.org/info/rfc9429/#section-5.6>
    // /// FIXME: Returned type.
    // fn process_remote_description(
    //     &self,
    //     cx: &mut CurrentRealm,
    //     session_description: &RTCSessionDescriptionInit,
    //     failure_callback: Box<dyn FnOnce() + Send + 'static>,
    //     success_callback: Box<dyn FnOnce() + Send + 'static>,
    // ) -> Result<(), ()> {
    //     // If the description is of type "rollback", follow the processing defined in Section 5.7
    //     // and skip the processing described in the rest of this section.
    //     if session_description.type_ == RTCSdpType::Rollback {
    //         // TODO: <https://www.rfc-editor.org/info/rfc9429/#section-5.7>
    //         return Ok(());
    //     }
    //
    //     // Otherwise, the type of the SessionDescription is checked against the current state of the
    //     // PeerConnection:
    //     //
    //     //     If the type is "offer", the PeerConnection state MUST be either "stable" or
    //     //     "have-remote-offer".
    //     //
    //     //     If the type is "pranswer" or "answer", the PeerConnection state MUST be either
    //     //     "have-local-offer" or "have-remote-pranswer".
    //     //
    //     // If the type is not correct for the current state, processing MUST stop and an error MUST
    //     // be returned.
    //     if session_description.type_ == RTCSdpType::Offer &&
    //         !matches!(self.signaling_state.get(),
    //             RTCSignalingState::Stable | RTCSignalingState::Have_remote_offer
    //         )
    //     {
    //         return Err(());
    //     }
    //     if matches!(session_description.type_, RTCSdpType::Pranswer | RTCSdpType::Answer) &&
    //         !matches!(self.signaling_state.get(),
    //             RTCSignalingState::Have_local_offer | RTCSignalingState::Have_remote_pranswer
    //         )
    //     {
    //         return Err(());
    //     }
    //
    //     // Next, the SessionDescription is parsed into a data structure, as described in Section 5.8
    //     // below. If parsing fails for any reason, processing MUST stop and an error MUST be
    //     // returned.
    //     // Finally, the parsed SessionDescription is applied as described in Section 5.10 below.
    //     let session_description = SessionDescription {
    //         sdp: session_description.sdp.clone().into(),
    //         type_: match session_description.type_ {
    //             RTCSdpType::Offer => SdpType::Offer,
    //             RTCSdpType::Pranswer => SdpType::Pranswer,
    //             RTCSdpType::Answer => SdpType::Answer,
    //             RTCSdpType::Rollback => SdpType::Rollback,
    //         },
    //     };
    //     let _ = self.controller
    //         .safe_borrow_mut(cx)
    //         .as_ref()
    //         .expect("RTCPeerConnection should have a WebRtcController")
    //         .set_remote_description(
    //             session_description,
    //             failure_callback,
    //             success_callback,
    //         );
    //
    //     Ok(())
    // }

    /// <https://w3c.github.io/webrtc-pc/#dfn-update-the-negotiation-needed-flag>
    fn udpate_negotiation_needed_flag(&self) {
        // Step 1. If the length of connection.[[Operations]] is not 0, then set
        // connection.[[UpdateNegotiationNeededFlagOnEmptyChain]] to true, and abort these steps.
        if !self.operations.borrow().is_empty() {
            self.update_negotiation_needed_flag_on_empty_chain.set(true);
            return;
        }

        // Step 2. Queue a task to run the following steps:
        let trusted_connection = Trusted::new(self);
        self.global()
            .task_manager()
            .networking_task_source()
            .queue(task!(create_answer_final: move |cx| {
                let connection = trusted_connection.root();

                // Step 2.1. If connection.[[IsClosed]] is true, abort these steps.
                if connection.is_closed.get() {
                    return;
                }

                // Step 2.2. If the length of connection.[[Operations]] is not 0, then set
                // connection.[[UpdateNegotiationNeededFlagOnEmptyChain]] to true, and abort these
                // steps.
                if !connection.operations.borrow().is_empty() {
                    connection.update_negotiation_needed_flag_on_empty_chain.set(true);
                    return;
                }

                // Step 2.3. If connection.[[SignalingState]] is not "stable", abort these steps.
                if connection.signaling_state.get() != RTCSignalingState::Stable {
                    return;
                }

                // Step 2.4. If the result of checking if negotiation is needed is false, clear the
                // negotiation-needed flag by setting connection.[[NegotiationNeeded]] to false, and
                // abort these steps.
                if !connection.check_if_negotiation_is_needed() {
                    connection.negotiation_needed.set(false);
                    return;
                }

                // Step 2.5. If connection.[[NegotiationNeeded]] is already true, abort these steps.
                if connection.negotiation_needed.get() {
                    return;
                }

                // Step 2.6. Set connection.[[NegotiationNeeded]] to true.
                connection.negotiation_needed.set(true);

                // Step 2.7. Fire an event named negotiationneeded at connection. 
                connection.upcast::<EventTarget>().fire_event(cx, atom!("negotiationneeded"));
            }));
    }

    /// <https://w3c.github.io/webrtc-pc/#dfn-check-if-negotiation-is-needed>
    fn check_if_negotiation_is_needed(&self) -> bool {
        // TODO:
        // Step 1. If any implementation-specific negotiation is required, as described at the start
        // of this section, return true.
        // Step 2. If connection.[[LocalIceCredentialsToReplace]] is not empty, return true.
        // Step 3. Let description be connection.[[CurrentLocalDescription]].
        // Step 4. If connection has created any RTCDataChannels, and no m= section in description
        // has been negotiated yet for data, return true.
        // Step 5. For each transceiver in connection's set of transceivers, perform the following
        // checks:
        // Sub-steps of Step 5.

        // Step 6. If all the preceding checks were performed and true was not returned, nothing
        // remains to be negotiated; return false.
        false
    }
}

impl RTCPeerConnectionMethods<crate::DomTypeHolder> for RTCPeerConnection {
    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection>
    fn Constructor(
        cx: &mut JSContext,
        window: &Window,
        proto: Option<HandleObject>,
        configuration: &RTCConfiguration,
    ) -> Fallible<DomRoot<RTCPeerConnection>> {
        // Step 1. If any of the steps enumerated below fails for a reason not specified here, throw
        // an UnknownError with the message attribute set to an appropriate description.

        // Step 2. Let connection be a newly created RTCPeerConnection object.
        // Step 3. Let connection have a [[DocumentOrigin]] internal slot, initialized to the
        // relevant settings object's origin.
        let connection = RTCPeerConnection::new(cx, window, proto);

        // Step 4. Let configuration be the method's first argument.

        // TODO:
        // Step 5. If the certificates value in configuration is non-empty, run the following steps
        // for each certificate in certificates:
        // Step 5.1. If the value of certificate.expires is less than the current time, throw an
        // InvalidAccessError.
        // Step 5.2. If certificate.[[Origin]] is not same origin with
        // connection.[[DocumentOrigin]], throw an InvalidAccessError.
        // Step 5.3. Store certificate.
        // Step 6. Else, generate one or more new RTCCertificate instances with this
        // RTCPeerConnection instance and store them. This MAY happen asynchronously and the value
        // of certificates remains undefined for the subsequent steps. As noted in Section 4.3.2.3
        // of [RFC8826], WebRTC utilizes self-signed rather than Public Key Infrastructure (PKI)
        // certificates, so that the expiration check is to ensure that keys are not used
        // indefinitely and additional certificate checks are unnecessary.

        // TODO:
        // Step 7. Initialize connection's ICE Agent.

        // FIXME:
        // Step 8. Let connection have a [[Configuration]] internal slot, initialized to null. Set
        // the configuration specified by configuration.
        // Step 9. Let connection have an [[IsClosed]] internal slot, initialized to false.
        // Step 10. Let connection have a [[NegotiationNeeded]] internal slot, initialized to false.
        // Step 11. Let connection have an [[SctpTransport]] internal slot, initialized to null.
        // Step 12. Let connection have an [[LastStableStateSctpTransport]] internal slot,
        // initialized to null.
        // Step 13. Let connection have a [[DataChannels]] internal slot, initialized to an empty
        // ordered set.
        // Step 14. Let connection have an [[Operations]] internal slot, representing an operations
        // chain, initialized to an empty list.
        // Step 15. Let connection have a [[UpdateNegotiationNeededFlagOnEmptyChain]] internal slot,
        // initialized to false.
        // Step 16. Let connection have an [[LastCreatedOffer]] internal slot, initialized to "".
        // Step 17. Let connection have an [[LastCreatedAnswer]] internal slot, initialized to "".
        // Step 18. Let connection have an [[EarlyCandidates]] internal slot, initialized to an
        // empty list.
        // Step 19. Let connection have an [[SignalingState]] internal slot, initialized to
        // "stable".
        // Step 20. Let connection have an [[IceConnectionState]] internal slot, initialized to
        // "new".
        // Step 21. Let connection have an [[IceGatheringState]] internal slot, initialized to
        // "new".
        // Step 22. Let connection have an [[ConnectionState]] internal slot, initialized to "new".
        // Step 23. Let connection have a [[PendingLocalDescription]] internal slot, initialized to
        // null.
        // Step 24. Let connection have a [[CurrentLocalDescription]] internal slot, initialized to
        // null.
        // Step 25. Let connection have a [[PendingRemoteDescription]] internal slot, initialized to
        // null.
        // Step 26. Let connection have a [[CurrentRemoteDescription]] internal slot, initialized to
        // null.
        // Step 27. Let connection have a [[LocalIceCredentialsToReplace]] internal slot,
        // initialized to an empty set.
        //
        // NOTE: Internal slot initialization is in Step 2.
        connection.set_configuration(cx, configuration)?;

        // Step 28. Return connection.
        Ok(connection)
    }

    // https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-icecandidate
    event_handler!(icecandidate, GetOnicecandidate, SetOnicecandidate);

    // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-ontrack
    event_handler!(track, GetOntrack, SetOntrack);

    // https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-iceconnectionstatechange
    event_handler!(
        iceconnectionstatechange,
        GetOniceconnectionstatechange,
        SetOniceconnectionstatechange
    );

    // https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-icegatheringstatechange
    event_handler!(
        icegatheringstatechange,
        GetOnicegatheringstatechange,
        SetOnicegatheringstatechange
    );

    // https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-onnegotiationneeded
    event_handler!(
        negotiationneeded,
        GetOnnegotiationneeded,
        SetOnnegotiationneeded
    );

    // https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-signalingstatechange
    event_handler!(
        signalingstatechange,
        GetOnsignalingstatechange,
        SetOnsignalingstatechange
    );

    // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-ondatachannel
    event_handler!(datachannel, GetOndatachannel, SetOndatachannel);

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-addicecandidate>
    fn AddIceCandidate(
        &self,
        current_realm: &mut CurrentRealm,
        candidate: &RTCIceCandidateInit,
    ) -> RootedPromise {
        let p = Promise::new_in_realm(current_realm);
        if candidate.sdpMid.is_none() && candidate.sdpMLineIndex.is_none() {
            p.reject_error(
                current_realm,
                Error::Type(c"one of sdpMid and sdpMLineIndex must be set".to_owned()),
            );
            return p;
        }

        // XXXManishearth add support for sdpMid
        if candidate.sdpMLineIndex.is_none() {
            p.reject_error(
                current_realm,
                Error::Type(c"servo only supports sdpMLineIndex right now".to_owned()),
            );
            return p;
        }

        // XXXManishearth this should be enqueued
        // https://w3c.github.io/webrtc-pc/#enqueue-an-operation

        self.controller
            .safe_borrow_mut(current_realm.no_gc())
            .as_ref()
            .unwrap()
            .add_ice_candidate(IceCandidate {
                sdp_mline_index: candidate.sdpMLineIndex.unwrap() as u32,
                candidate: candidate.candidate.to_string(),
            });

        // XXXManishearth add_ice_candidate should have a callback
        p.resolve_native(current_realm, &());
        p
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-createoffer>
    fn CreateOffer(
        &self,
        cx: &mut CurrentRealm,
        _options: &RTCOfferOptions,
    ) -> RootedPromise {
        // Step 1. Let connection be the RTCPeerConnection object on which the method was invoked.

        // Step 2. If connection.[[IsClosed]] is true, return a promise rejected with a newly
        // created InvalidStateError.
        if self.is_closed.get() {
            let promise = Promise::new_in_realm(cx);
            promise.reject_error(cx, Error::InvalidState(Some(
                "Connection is closed".into()
            )));
            return promise;
        }

        // Step 3. Return the result of chaining the result of creating an offer with connection to
        // connection's operations chain.
        self.chain_operation(cx, Operation::CreateOffer)
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-createanswer>
    fn CreateAnswer(
        &self,
        cx: &mut CurrentRealm,
        _options: &RTCAnswerOptions,
    ) -> RootedPromise {
        // Step 1. Let connection be the RTCPeerConnection object on which the method was invoked.

        // Step 2. If connection.[[IsClosed]] is true, return a promise rejected with a newly
        // created InvalidStateError.
        if self.is_closed.get() {
            let promise = Promise::new_in_realm(cx);
            promise.reject_error(cx, Error::InvalidState(Some(
                "Connection is closed".into()
            )));
            return promise;
        }

        // Step 3. Return the result of chaining the result of creating an answer with connection to
        // connection's operations chain.
        self.chain_operation(cx, Operation::CreateAnswer)

        // let p = Promise::new_in_realm(current_realm);
        // if self.closed.get() {
        //     p.reject_error(current_realm, Error::InvalidState(None));
        //     return p;
        // }
        // self.answer_promises
        //     .safe_borrow_mut(current_realm.no_gc())
        //     .push(p.to_traced());
        // self.create_answer();
        //
        // // FIXME: Remove this promise rejection when implementing the backend part of this method.
        // p.reject_error(
        //     current_realm,
        //     Error::NotSupported(Some("Not supported this method".into())),
        // );
        //
        // p
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-localdescription>
    fn GetLocalDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The localDescription attribute MUST return the local description.
        //
        // The local description is [[PendingLocalDescription]] if it is not null, otherwise it is
        // [[CurrentLocalDescription]].
        self.pending_local_description.get().or_else(|| self.current_local_description.get())
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-currentlocaldesc>
    fn GetCurrentLocalDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The currentLocalDescription attribute MUST return [[CurrentLocalDescription]].
        self.current_local_description.get()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-pendinglocaldesc>
    fn GetPendingLocalDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The pendingLocalDescription attribute MUST return [[PendingLocalDescription]].
        self.pending_local_description.get()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-remotedescription>
    fn GetRemoteDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The remoteDescription attribute MUST return the remote description.
        //
        // The remote description is [[PendingRemoteDescription]] if it is not null, otherwise it is
        // [[CurrentRemoteDescription]]. 
        self.pending_remote_description.get().or_else(|| self.current_remote_description.get())
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-currentremotedesc>
    fn GetCurrentRemoteDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The currentRemoteDescription attribute MUST return [[CurrentRemoteDescription]].
        self.current_remote_description.get()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-pendingremotedesc>
    fn GetPendingRemoteDescription(&self) -> Option<DomRoot<RTCSessionDescription>> {
        // The pendingRemoteDescription attribute MUST return [[PendingRemoteDescription]].
        self.pending_remote_description.get()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setlocaldescription>
    fn SetLocalDescription(
        &self,
        cx: &mut CurrentRealm,
        description: &RTCLocalSessionDescriptionInit,
    ) -> RootedPromise {
        // Step 1. Let description be the method's first argument.
        // Step 2. Let connection be the RTCPeerConnection object on which the method was invoked.

        // Step 3. Let sdp be description.sdp.
        // Step 4. Return the result of chaining the following steps to connection's operations
        // chain:
        self.chain_operation(cx, Operation::SetLocalDescription(description.clone()))
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setremotedescription>
    fn SetRemoteDescription(
        &self,
        cx: &mut CurrentRealm,
        description: &RTCSessionDescriptionInit,
    ) -> RootedPromise {
        // Step 1. Let description be the method's first argument.
        // Step 2. Let connection be the RTCPeerConnection object on which the method was invoked.

        // Step 3. Return the result of chaining the following steps to connection's operations
        // chain:
        self.chain_operation(cx, Operation::SetRemoteDescription(description.clone()))
    }

    /// <https://w3c.github.io/webrtc-pc/#legacy-interface-extensions>
    fn AddStream(&self, stream: &MediaStream) {
        for track in &*stream.get_tracks() {
            self.controller
                .borrow()
                .as_ref()
                .unwrap()
                .add_stream(&track.id());
        }
    }

    /// <https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-icegatheringstate>
    fn IceGatheringState(&self) -> RTCIceGatheringState {
        self.gathering_state.get()
    }

    /// <https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-iceconnectionstate>
    fn IceConnectionState(&self) -> RTCIceConnectionState {
        self.ice_connection_state.get()
    }

    /// <https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-signalingstate>
    fn SignalingState(&self) -> RTCSignalingState {
        self.signaling_state.get()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-getconfiguration>
    fn GetConfiguration(&self) -> RTCConfiguration {
        // When this method is called, the user agent MUST return the RTCConfiguration object stored
        // in the [[Configuration]] internal slot.
        self.configuration
            .borrow()
            .as_ref()
            .expect("Constructor guarantees the [[Configuration]] internal slot has a RTCConfiguration")
            .clone()
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-setconfiguration>
    fn SetConfiguration(&self, cx: &mut JSContext, configuration: &RTCConfiguration) -> ErrorResult {
        // Step 1. Let connection be the RTCPeerConnection on which the method was invoked.

        // Step 2. If connection.[[IsClosed]] is true, throw an InvalidStateError.
        if self.is_closed.get() {
            return Err(Error::InvalidState(Some("Connection is closed".into())));
        }

        // Step 3. Set the configuration specified by configuration.
        self.set_configuration(cx, configuration)?;

        Ok(())
    }

    /// <https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close>
    fn Close(&self, cx: &mut JSContext) {
        // Step 1
        if self.closed.get() {
            return;
        }
        // Step 2
        self.closed.set(true);

        // Step 4
        self.signaling_state.set(RTCSignalingState::Closed);

        // Step 5 handled by backend
        self.controller
            .safe_borrow_mut(cx.no_gc())
            .as_ref()
            .unwrap()
            .quit();

        // Step 6
        for val in self.data_channels.borrow().values() {
            val.on_state_change(cx, DataChannelState::Closed);
        }

        // Step 7-10
        // (no current support for transports, etc)

        // Step 11
        self.ice_connection_state.set(RTCIceConnectionState::Closed);

        // Step 11
        // (no current support for connection state)
    }

    /// <https://www.w3.org/TR/webrtc/#dom-peerconnection-createdatachannel>
    fn CreateDataChannel(
        &self,
        cx: &mut JSContext,
        label: USVString,
        init: &RTCDataChannelInit,
    ) -> DomRoot<RTCDataChannel> {
        RTCDataChannel::new(cx, &self.global(), self, label, init, None)
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcpeerconnection-addtransceiver>
    fn AddTransceiver(
        &self,
        cx: &mut JSContext,
        _track_or_kind: MediaStreamTrackOrString,
        init: &RTCRtpTransceiverInit,
    ) -> DomRoot<RTCRtpTransceiver> {
        RTCRtpTransceiver::new(cx, &self.global(), init.direction)
    }
}

impl Convert<RTCSessionDescriptionInit> for SessionDescription {
    fn convert(self) -> RTCSessionDescriptionInit {
        let type_ = match self.type_ {
            SdpType::Answer => RTCSdpType::Answer,
            SdpType::Offer => RTCSdpType::Offer,
            SdpType::Pranswer => RTCSdpType::Pranswer,
            SdpType::Rollback => RTCSdpType::Rollback,
        };
        RTCSessionDescriptionInit {
            type_,
            sdp: self.sdp.into(),
        }
    }
}

impl Convert<SessionDescription> for &RTCSessionDescriptionInit {
    fn convert(self) -> SessionDescription {
        let type_ = match self.type_ {
            RTCSdpType::Answer => SdpType::Answer,
            RTCSdpType::Offer => SdpType::Offer,
            RTCSdpType::Pranswer => SdpType::Pranswer,
            RTCSdpType::Rollback => SdpType::Rollback,
        };
        SessionDescription {
            type_,
            sdp: self.sdp.to_string(),
        }
    }
}

impl Convert<RTCIceGatheringState> for GatheringState {
    fn convert(self) -> RTCIceGatheringState {
        match self {
            GatheringState::New => RTCIceGatheringState::New,
            GatheringState::Gathering => RTCIceGatheringState::Gathering,
            GatheringState::Complete => RTCIceGatheringState::Complete,
        }
    }
}

impl Convert<RTCIceConnectionState> for IceConnectionState {
    fn convert(self) -> RTCIceConnectionState {
        match self {
            IceConnectionState::New => RTCIceConnectionState::New,
            IceConnectionState::Checking => RTCIceConnectionState::Checking,
            IceConnectionState::Connected => RTCIceConnectionState::Connected,
            IceConnectionState::Completed => RTCIceConnectionState::Completed,
            IceConnectionState::Disconnected => RTCIceConnectionState::Disconnected,
            IceConnectionState::Failed => RTCIceConnectionState::Failed,
            IceConnectionState::Closed => RTCIceConnectionState::Closed,
        }
    }
}

impl Convert<RTCSignalingState> for SignalingState {
    fn convert(self) -> RTCSignalingState {
        match self {
            SignalingState::Stable => RTCSignalingState::Stable,
            SignalingState::HaveLocalOffer => RTCSignalingState::Have_local_offer,
            SignalingState::HaveRemoteOffer => RTCSignalingState::Have_remote_offer,
            SignalingState::HaveLocalPranswer => RTCSignalingState::Have_local_pranswer,
            SignalingState::HaveRemotePranswer => RTCSignalingState::Have_remote_pranswer,
            SignalingState::Closed => RTCSignalingState::Closed,
        }
    }
}

#[derive(Clone, JSTraceable, MallocSizeOf)]
enum Operation {
    /// Operation demo
    DoNothing,
    /// <https://w3c.github.io/webrtc-pc/#dfn-creating-an-offer>
    CreateOffer,
    /// <https://w3c.github.io/webrtc-pc/#dfn-creating-an-answer>
    CreateAnswer,
    /// Step 3, and sub-steps of Step 4 of
    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setlocaldescription>
    SetLocalDescription(RTCLocalSessionDescriptionInit),
    /// Step 3 of
    /// <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setremotedescription>
    SetRemoteDescription(RTCSessionDescriptionInit),
}

#[derive(Clone, JSTraceable, MallocSizeOf)]
#[cfg_attr(crown, crown::unrooted_must_root_lint::must_root)]
struct ChainedOperation {
    connection: Dom<RTCPeerConnection>,
    promise: TracedPromise,
    operation: Operation,
    promise_handler: Dom<PromiseNativeHandler>,
}

impl ChainedOperation {
    fn root(&self, cx: &mut JSContext) -> RootedOperation {
        RootedOperation {
            connection: DomRoot::from_ref(&self.connection),
            promise: self.promise.root(cx),
            operation: self.operation.clone(),
            promise_handler: DomRoot::from_ref(&self.promise_handler),
        }
    }
}

struct RootedOperation {
    connection: DomRoot<RTCPeerConnection>,
    promise: RootedPromise,
    operation: Operation,
    promise_handler: DomRoot<PromiseNativeHandler>,
}

impl RootedOperation {
    fn execute(&self, cx: &mut CurrentRealm) -> RootedPromise {
        // NOTE: Remember to append `&self.promise_handler` to the returned promise. If the returned
        // promise is created in other functions called from here, remember to pass down the handler
        // so that those functions can append the handler.
        match &self.operation {
            // Operation demo
            Operation::DoNothing => {
                // Step 1. Let p be a new promise.
                let promise = Promise::new(cx, &self.connection.global());
                promise.append_native_handler(cx, &self.promise_handler);

                // Step 2. In parallel, throw a InvalidStateError.
                let trusted_promise = TrustedPromise::new(&promise);
                self.connection
                    .global()
                    .task_manager()
                    .dom_manipulation_task_source()
                    .queue(task!(do_nothing: move |cx| {
                        let promise = trusted_promise.root(cx);
                        promise.reject_error(cx,Error::InvalidState(Some(
                            "DoNothing operation is called".into()
                        )));
                    }));

                // Step 3. Return p.
                promise
            },
            // <https://w3c.github.io/webrtc-pc/#dfn-creating-an-offer>
            Operation::CreateOffer => self.connection.create_offer(cx, &self.promise_handler),
            // <https://w3c.github.io/webrtc-pc/#dfn-creating-an-answer>
            Operation::CreateAnswer => self.connection.create_answer(cx, &self.promise_handler),
            // Step 3, and sub-steps of Step 4 of
            // <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setlocaldescription>
            Operation::SetLocalDescription(description) => {
                // Step 3. Let sdp be description.sdp.
                let mut sdp = description.sdp.clone();

                // Step 4.1. Let type be description.type if present, or "offer" if not present and
                // connection.[[SignalingState]] is either "stable", "have-local-offer", or
                // "have-remote-pranswer"; otherwise "answer".
                let type_ = description.type_.as_ref().cloned().unwrap_or_else(|| {
                    if matches!(
                        self.connection.signaling_state.get(),
                        RTCSignalingState::Stable |
                        RTCSignalingState::Have_local_offer |
                        RTCSignalingState::Have_remote_pranswer
                    ) {
                        RTCSdpType::Offer
                    } else {
                        RTCSdpType::Answer
                    }
                });

                // Step 4.2. If type is "offer", and sdp is not the empty string and not equal to
                // connection.[[LastCreatedOffer]], then return a promise rejected with a newly
                // created InvalidModificationError and abort these steps.
                if type_ == RTCSdpType::Offer &&
                    sdp != "" &&
                    *sdp != *self.connection.last_created_offer.borrow()
                {
                    let promise = Promise::new_in_realm(cx);
                    promise.append_native_handler(cx, &self.promise_handler);
                    promise.reject_error(cx,Error::InvalidModification(Some(
                        "Invalid modification on local description".into()
                    )));
                    return promise;
                }

                // Step 4.3. If type is "answer" or "pranswer", and sdp is not the empty string and
                // not equal to connection.[[LastCreatedAnswer]], then return a promise rejected
                // with a newly created InvalidModificationError and abort these steps.
                if matches!(type_, RTCSdpType::Answer | RTCSdpType::Pranswer) &&
                    sdp != "" &&
                    *sdp != *self.connection.last_created_answer.borrow()
                {
                    let promise = Promise::new_in_realm(cx);
                    promise.append_native_handler(cx, &self.promise_handler);
                    promise.reject_error(cx,Error::InvalidModification(Some(
                        "Invalid modification on local description".into()
                    )));
                    return promise;
                }

                // Step 4.4. If sdp is the empty string, and type is "offer", then run the following
                // sub steps:
                if sdp == "" && type_ == RTCSdpType::Offer {
                    // Step 4.4.1. Set sdp to the value of connection.[[LastCreatedOffer]].
                    sdp = self.connection.last_created_offer.borrow().clone().root();

                    // TODO:
                    // Step 4.4.2. If sdp is the empty string, or if it no longer accurately
                    // represents the offerer's system state of connection, then let p be the result
                    // of creating an offer with connection, and return the result of reacting to p
                    // with a fulfillment step that sets the local session description indicated by
                    // its first argument.
                }


                // Step 4.5. If sdp is the empty string, and type is "answer" or "pranswer", then
                // run the following sub steps:
                if sdp == "" && matches!(type_, RTCSdpType::Answer | RTCSdpType::Pranswer) {
                    // Step 4.5.1. Set sdp to the value of connection.[[LastCreatedAnswer]].
                    sdp = self.connection.last_created_answer.borrow().clone().root();

                    // TODO:
                    // Step 4.5.2. If sdp is the empty string, or if it no longer accurately
                    // represents the answerer's system state of connection, then let p be the
                    // result of creating an answer with connection, and return the result of
                    // reacting to p with the following fulfillment steps:
                    // Step 4.5.2.1. Let answer be the first argument to these fulfillment steps.
                    // Step 4.5.2.2. Return the result of setting the local session description
                    // indicated by {type, answer.sdp}.
                }

                // Step 4.6. Return the result of setting the local session description indicated by
                // {type, sdp}.
                self.connection.set_local_session_description(
                    cx,
                    &RTCSessionDescriptionInit {
                        type_,
                        sdp,
                    },
                    None,
                    Some(&self.promise_handler),
                )
            },
            // Step 3 of <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setremotedescription>
            Operation::SetRemoteDescription(description) => {
                // Step 3.1 If description.type is "offer" and is invalid for the current
                // connection.[[SignalingState]] as described in [RFC9429] (section 5.5. and section
                // 5.6.), then run the following sub steps:
                if description.type_ == RTCSdpType::Offer &&
                    !matches!(self.connection.signaling_state.get(),
                        RTCSignalingState::Stable | RTCSignalingState::Have_remote_offer)
                {
                    // Step 3.1.1. Let p be the result of setting the local session description
                    // indicated by {type: "rollback"}.
                    let promise = self.connection.set_local_session_description(
                        cx,
                        &RTCSessionDescriptionInit {
                            type_: RTCSdpType::Rollback,
                            sdp: DOMString::new(),
                        },
                        None,
                        None,
                    );

                    // Step 3.1.2. Return the result of reacting to p with a fulfillment step that
                    // sets the remote session description description, and abort these steps.
                    let returned_promise = Promise::new_in_realm(cx);
                    rooted!(&in(cx) let mut returned_promise_fulfillment_handler =
                        Some(SetRemoteDescrptionPromiseHandler {
                            connection: Dom::from_ref(&self.connection),
                            description: description.clone(),
                            returned_promise: returned_promise.to_traced(),
                            promise_handler: Dom::from_ref(&self.promise_handler),
                        })
                    );
                    let returned_promise_handler = PromiseNativeHandler::new(
                        cx,
                        &self.connection.global(),
                        returned_promise_fulfillment_handler.take().map(|handler| Box::new(handler) as Box<_>),
                        None,
                    );
                    promise.append_native_handler(cx, &returned_promise_handler);
                    return returned_promise;
                }

                // Step 3.2. Return the result of setting the remote session description
                // description.
                self.connection.set_remote_session_description(
                    cx,
                    description,
                    None,
                    Some(&self.promise_handler),
                )
            },
        }
    }
}

#[derive(JSTraceable, MallocSizeOf)]
#[cfg_attr(crown, crown::unrooted_must_root_lint::must_root)]
struct OperationPromiseFulfillmentHandler {
    connection: Dom<RTCPeerConnection>,
    promise: TracedPromise,
}

impl js::gc::Rootable for OperationPromiseFulfillmentHandler {}

impl Callback for OperationPromiseFulfillmentHandler {
    // Step 7.1 and 7.2 of <https://w3c.github.io/webrtc-pc/#chain-an-asynchronous-operation>
    fn callback(&self, cx: &mut CurrentRealm, v: HandleValue) {
        // Step 7.1. If connection.[[IsClosed]] is true, abort these steps.
        if self.connection.is_closed.get() {
            return;
        }

        // Step 7.2. If the promise returned by operation was fulfilled with a value, fulfill p with
        // that value.
        self.promise.resolve(cx, v)
    }
}

#[derive(JSTraceable, MallocSizeOf)]
#[cfg_attr(crown, crown::unrooted_must_root_lint::must_root)]
struct OperationPromiseRejectionHandler {
    connection: Dom<RTCPeerConnection>,
    promise: TracedPromise,
}

impl js::gc::Rootable for OperationPromiseRejectionHandler {}

impl Callback for OperationPromiseRejectionHandler {
    // Step 7.1 and 7.3 of <https://w3c.github.io/webrtc-pc/#chain-an-asynchronous-operation>
    fn callback(&self, cx: &mut CurrentRealm, v: HandleValue) {
        // Step 7.1. If connection.[[IsClosed]] is true, abort these steps.
        if self.connection.is_closed.get() {
            return;
        }

        // Step 7.3. If the promise returned by operation was rejected with a value, reject p with
        // that value.
        self.promise.reject(cx, v)
    }
}

#[derive(JSTraceable, MallocSizeOf)]
#[cfg_attr(crown, crown::unrooted_must_root_lint::must_root)]
struct ChainedPromiseHandler {
    connection: Dom<RTCPeerConnection>,
}

impl js::gc::Rootable for ChainedPromiseHandler {}

impl Callback for ChainedPromiseHandler {
    // Step 7.4 of <https://w3c.github.io/webrtc-pc/#chain-an-asynchronous-operation>
    fn callback(&self, cx: &mut CurrentRealm, _v: HandleValue) {
        // Step 7.4.1. If connection.[[IsClosed]] is true, abort these steps.
        if self.connection.is_closed.get() {
            return;
        }

        // Step 7.4.2. Remove the first element of [[Operations]].
        {
            let mut operations = self.connection.operations.safe_borrow_mut(cx.no_gc());
            operations.pop_front();
        }

        // Step 7.4.3. If [[Operations]] is non-empty, execute the operation represented by the
        // first element of [[Operations]], and abort these steps.
        if let Some(operation) = self.connection.operations.borrow().front().map(|operation| operation.root(cx)) {
            operation.execute(cx);
            return;
        }

        // Step 7.4.4. If connection.[[UpdateNegotiationNeededFlagOnEmptyChain]] is false, abort
        // these steps.
        if !self.connection.update_negotiation_needed_flag_on_empty_chain.get() {
            return;
        }

        // Step 7.4.5. Set connection.[[UpdateNegotiationNeededFlagOnEmptyChain]] to false.
        self.connection.update_negotiation_needed_flag_on_empty_chain.set(false);

        // Step 7.4.6. Update the negotiation-needed flag for connection.
        self.connection.udpate_negotiation_needed_flag();
    }
}

#[derive(JSTraceable, MallocSizeOf)]
#[cfg_attr(crown, crown::unrooted_must_root_lint::must_root)]
struct SetRemoteDescrptionPromiseHandler {
    connection: Dom<RTCPeerConnection>,
    description: RTCSessionDescriptionInit,
    returned_promise: TracedPromise,
    promise_handler: Dom<PromiseNativeHandler>,
}

impl js::gc::Rootable for SetRemoteDescrptionPromiseHandler {}

impl Callback for SetRemoteDescrptionPromiseHandler {
    // The fulfillment step in Step 3.1.2 of
    // <https://w3c.github.io/webrtc-pc/#dom-peerconnection-setremotedescription>
    fn callback(&self, cx: &mut CurrentRealm, _v: HandleValue) {
        // Set the remote session description description
        self.connection.set_remote_session_description(
            cx,
            &self.description,
            Some(&self.returned_promise),
            Some(&self.promise_handler),
        );
    }
}

/// <https://w3c.github.io/webrtc-pc/#dfn-validate-an-ice-server-url>
fn validate_ice_server_url(
    url: &str,
    username: Option<&str>,
    credential: Option<&str>,
) -> ErrorResult {
    // Step 1. Let parsedURL be the result of parsing url.
    // Step 2. If any of the following conditions apply, then throw a "SyntaxError" DOMException:
    //     * parsedURL is failure
    //     * parsedURL's scheme is neither "stun", "stuns", "turn", nor "turns"
    //     * parsedURL does not have an opaque path
    //     * parsedURL's opaque path contains one or more "/" or "@"
    //     * parsedURL's fragment is non-null
    //     * parsedURL's scheme is "stun" or "stuns", and parsedURL's query is non-null
    let parsed_url = ServoUrl::parse(url)
        .map_err(|_| Error::Syntax(Some("Failed to parse ICE server URL".into())))?;
    if !matches!(parsed_url.scheme(), "stun" | "stuns" | "turn" | "turns") {
        return Err(Error::Syntax(Some(
            r#"The ICE server URL's scheme is neither "stun", "stuns", "turn", nor "turns""#.into(),
        )));
    }
    if !parsed_url.cannot_be_a_base() {
        return Err(Error::Syntax(Some(
            "The ICE server URL's scheme does not have an opaque path".into(),
        )));
    }
    if parsed_url.path().contains(['/', '@']) {
        return Err(Error::Syntax(Some(
            r#"The ICE server URL's opaque path contains one or more "/" or "@""#.into(),
        )));
    }
    if parsed_url.fragment().is_some() {
        return Err(Error::Syntax(Some(
            "The ICE server URL's fragment is non-null".into(),
        )));
    }
    if matches!(parsed_url.scheme(), "stun" | "stuns") && parsed_url.query().is_some() {
        return Err(Error::Syntax(Some(
            r#"The ICE server URL's scheme is "stun" or "stuns", and query is non-null"#.into(),
        )));
    }

    // Step 3. If parsedURL's scheme is not implemented by the user agent, then throw a
    // NotSupportedError.
    //
    // NOTE: Support all of "stun", "stuns", "tunr" and "turns".

    // Step 4. Let hostAndPortURL be result of parsing the concatenation of "https://" and
    // parsedURL's path.
    // Step 5. If hostAndPortURL is failure, then throw a "SyntaxError" DOMException.
    let host_and_port_url = ServoUrl::parse(&format!("https://{}", parsed_url.path()))
        .map_err(|_| Error::Syntax(Some("Failed to parse the hostAndPortURL".into())))?;

    // If hostAndPortURL's path, username, or password is non-null, then throw a "SyntaxError"
    // DOMException.
    //
    // NOTE: For HTTPS URLs, ServoUrl::path returns "/" when the path is empty or "/", which are
    // considered as null paths. So, we should
    // use
    //     host_and_port_url.path() != "/"
    // instead of
    //     host_and_port_url.path() != ""
    // to detect non-null paths.
    //
    // However, for HTTPS URLs, ServoUrl::path also returns "/" when the path is "\\" (a single
    // backslash), which is consider as a non-null path. So, we should add an extra condition
    //     parsed_url.path().contains('\\'))
    // to rule out this case.
    //
    // See: https://searchfox.org/firefox-main/rev/cd555a874a30a49ae70d549ccda5f7b3766184b0/dom/media/webrtc/common/IceServerParser.cpp#133-150
    if host_and_port_url.path() != "/" ||
        parsed_url.path().contains('\\') ||
        !host_and_port_url.username().is_empty() ||
        host_and_port_url.password().is_some()
    {
        return Err(Error::Syntax(Some(
            "The hostAndPortURL's path, username, or password is non-null".into(),
        )));
    }

    // Step 6. If parsedURL's query is non-null and if parsedURL's query is different from either
    // "transport=udp" or "transport=tcp", throw a "SyntaxError" DOMException.
    if parsed_url
        .query()
        .is_some_and(|query| !matches!(query, "transport=udp" | "transport=tcp"))
    {
        return Err(Error::Syntax(Some(
            concat!(
                "The ICE server URL's query is non-null and different from either ",
                r#""transport=udp" or "transport=tcp\""#
            )
            .into(),
        )));
    }

    // Step 7. If parsedURL's' scheme is "turn" or "turns", and either of server.username or
    // server.credential are missing or their UTF-8 representations fail to conform to [RFC8489]
    // section 14.3 and [RFC8265] section 4.1 respectively, then throw an InvalidAccessError.
    //
    // NOTE: precis_profiles::OpaqueString assumes the input is a password and thus reject an empty
    // string. We should add an extra condition to allow an empty string for username.
    if matches!(parsed_url.scheme(), "turn" | "turns") &&
        (username.is_none_or(|username| {
            username.len() > 509 || !(OpaqueString::enforce(username).is_ok() || username == "")
        }) || credential.is_none_or(|credential| !OpaqueString::enforce(credential).is_ok()))
    {
        return Err(Error::InvalidAccess(Some(
            "Invalid UTF-8 representations of ICE server username or credential".into(),
        )));
    }

    Ok(())
}
