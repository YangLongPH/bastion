use std::sync::atomic::{AtomicU32, Ordering};
use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_INVALIDARG, E_NOINTERFACE, S_FALSE, S_OK};
use windows::Win32::System::Com::{IClassFactory, IClassFactory_Impl};
use windows_core::{implement, IUnknown, Interface, BOOL, GUID, HRESULT};
use winscardauth_common::{log_info, CLSID_FILTER, CLSID_PROVIDER};

use crate::filter::WinScardFilter;
use crate::provider::WinScardProvider;

static OBJECT_COUNT: AtomicU32 = AtomicU32::new(0);

pub fn dll_add_ref() {
    OBJECT_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub fn dll_release() {
    OBJECT_COUNT.fetch_sub(1, Ordering::Relaxed);
}

pub fn can_unload_now() -> HRESULT {
    if OBJECT_COUNT.load(Ordering::Relaxed) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[implement(IClassFactory)]
pub struct ClassFactory {
    clsid: GUID,
}

impl ClassFactory {
    pub fn new(clsid: GUID) -> Self {
        dll_add_ref();
        Self { clsid }
    }
}

impl Drop for ClassFactory {
    fn drop(&mut self) {
        dll_release();
    }
}

impl IClassFactory_Impl for ClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: windows_core::Ref<IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut core::ffi::c_void,
    ) -> windows_core::Result<()> {
        if ppvobject.is_null() || riid.is_null() {
            return Err(E_INVALIDARG.into());
        }
        unsafe { *ppvobject = std::ptr::null_mut() };
        if !punkouter.is_null() {
            return Err(windows::Win32::Foundation::CLASS_E_NOAGGREGATION.into());
        }

        let target_iid = unsafe { *riid };
        if self.clsid == CLSID_PROVIDER {
            let unknown: IUnknown = WinScardProvider::new().into();
            return unsafe { unknown.query(&target_iid, ppvobject).ok() };
        }
        if self.clsid == CLSID_FILTER {
            let unknown: IUnknown = WinScardFilter::new().into();
            return unsafe { unknown.query(&target_iid, ppvobject).ok() };
        }

        Err(E_NOINTERFACE.into())
    }

    fn LockServer(&self, flock: BOOL) -> windows_core::Result<()> {
        if flock.as_bool() {
            dll_add_ref();
        } else {
            dll_release();
        }
        Ok(())
    }
}

pub unsafe fn get_class_object(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut core::ffi::c_void,
) -> HRESULT {
    if rclsid.is_null() || riid.is_null() || ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = std::ptr::null_mut() };
    let clsid = unsafe { *rclsid };
    if clsid != CLSID_PROVIDER && clsid != CLSID_FILTER {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    log_info!("COM", "DllGetClassObject matched CLSID {:?}", clsid);
    let factory: IClassFactory = ClassFactory::new(clsid).into();
    unsafe { factory.query(riid, ppv) }
}
