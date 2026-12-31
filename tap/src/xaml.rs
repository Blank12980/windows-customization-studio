//! Интерфейсы XAML-диагностики, описанные по `xamlOM.h` (Windows SDK 10.0.26100).
//!
//! В крейте `windows` этих интерфейсов нет, поэтому порядок методов и раскладка
//! структур переписаны вручную и сверены с заголовком. Ошибка в порядке методов
//! привела бы к падению Explorer, поэтому ничего здесь не «улучшается» на глаз.

use std::ffi::c_void;
use windows::Win32::Foundation::RECT;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::core::{BSTR, HRESULT, IUnknown, IUnknown_Vtbl, interface};

pub type InstanceHandle = u64;

/// Строка BSTR, принадлежащая вызывающему: освобождать её здесь не нужно.
pub type RawBstr = *const u16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourceInfo {
    pub file_name: RawBstr,
    pub line: u32,
    pub column: u32,
    pub position: u32,
    pub hash: RawBstr,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParentChildRelation {
    pub parent: InstanceHandle,
    pub child: InstanceHandle,
    pub index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VisualElement {
    pub handle: InstanceHandle,
    pub source: SourceInfo,
    pub type_name: RawBstr,
    pub name: RawBstr,
    pub children: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropertyChainSource {
    pub handle: InstanceHandle,
    pub target_type: RawBstr,
    pub name: RawBstr,
    pub source: i32,
    pub info: SourceInfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropertyChainValue {
    pub index: u32,
    pub type_name: RawBstr,
    pub declaring_type: RawBstr,
    pub value_type: RawBstr,
    pub item_type: RawBstr,
    pub value: RawBstr,
    pub overridden: i32,
    pub metadata_bits: i64,
    pub property_name: RawBstr,
    pub chain_index: u32,
}

pub const MUTATION_ADD: i32 = 0;

#[interface("AA7A8931-80E4-4FEC-8F3B-553F87B4966E")]
pub unsafe trait IVisualTreeServiceCallback: IUnknown {
    pub unsafe fn OnVisualTreeChange(
        &self,
        relation: ParentChildRelation,
        element: VisualElement,
        mutation: i32,
    ) -> HRESULT;
}

#[interface("A593B11A-D17F-48BB-8F66-83910731C8A5")]
pub unsafe trait IVisualTreeService: IUnknown {
    pub unsafe fn AdviseVisualTreeChange(&self, callback: *mut c_void) -> HRESULT;
    pub unsafe fn UnadviseVisualTreeChange(&self, callback: *mut c_void) -> HRESULT;
    pub unsafe fn GetEnums(&self, count: *mut u32, enums: *mut *mut c_void) -> HRESULT;
    pub unsafe fn CreateInstance(
        &self,
        type_name: *const u16,
        value: *const u16,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn GetPropertyValuesChain(
        &self,
        handle: InstanceHandle,
        source_count: *mut u32,
        sources: *mut *mut PropertyChainSource,
        property_count: *mut u32,
        values: *mut *mut PropertyChainValue,
    ) -> HRESULT;
    pub unsafe fn SetProperty(
        &self,
        handle: InstanceHandle,
        value: InstanceHandle,
        index: u32,
    ) -> HRESULT;
    pub unsafe fn ClearProperty(&self, handle: InstanceHandle, index: u32) -> HRESULT;
    pub unsafe fn GetCollectionCount(&self, handle: InstanceHandle, count: *mut u32) -> HRESULT;
    pub unsafe fn GetCollectionElements(
        &self,
        handle: InstanceHandle,
        start: u32,
        count: *mut u32,
        values: *mut *mut c_void,
    ) -> HRESULT;
    pub unsafe fn AddChild(
        &self,
        parent: InstanceHandle,
        child: InstanceHandle,
        index: u32,
    ) -> HRESULT;
    pub unsafe fn RemoveChild(&self, parent: InstanceHandle, index: u32) -> HRESULT;
    pub unsafe fn ClearChildren(&self, parent: InstanceHandle) -> HRESULT;
}

// Первые два метода IVisualTreeService2 из xamlOM.h.
#[interface("130F5136-EC43-4F61-89C7-9801A36D2E95")]
unsafe trait IVisualTreeService2: IVisualTreeService {
    unsafe fn GetPropertyIndex(
        &self,
        object: InstanceHandle,
        name: *const u16,
        index: *mut u32,
    ) -> HRESULT;
    unsafe fn GetProperty(
        &self,
        object: InstanceHandle,
        index: u32,
        value: *mut InstanceHandle,
    ) -> HRESULT;
}

pub fn original_value(
    service: &IVisualTreeService,
    handle: InstanceHandle,
    index: u32,
) -> Option<InstanceHandle> {
    use windows::core::Interface;
    let service = service.cast::<IVisualTreeService2>().ok()?;
    let mut value = 0;
    let hr = unsafe { service.GetProperty(handle, index, &mut value) };
    (hr.is_ok() && value != 0).then_some(value)
}

pub fn restore_value(
    service: &IVisualTreeService,
    handle: InstanceHandle,
    index: u32,
    original: Option<InstanceHandle>,
) -> bool {
    if let Some(value) = original
        && unsafe { service.SetProperty(handle, value, index) }.is_ok()
    {
        return true;
    }
    unsafe { service.ClearProperty(handle, index) }.is_ok()
}

#[interface("18C9E2B6-3F43-4116-9F2B-FF935D7770D2")]
pub unsafe trait IXamlDiagnostics: IUnknown {
    pub unsafe fn GetDispatcher(&self, dispatcher: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetUiLayer(&self, layer: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetApplication(&self, application: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetIInspectableFromHandle(
        &self,
        handle: InstanceHandle,
        instance: *mut *mut c_void,
    ) -> HRESULT;
    pub unsafe fn GetHandleFromIInspectable(
        &self,
        instance: *mut c_void,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn HitTest(
        &self,
        rect: RECT,
        count: *mut u32,
        handles: *mut *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn RegisterInstance(
        &self,
        instance: *mut c_void,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn GetInitializationData(&self, data: *mut *mut u16) -> HRESULT;
}

// Microsoft.UI.winmd, Microsoft.UI.Dispatching.IDispatcherQueueStatics.
#[interface("CD3382EA-A455-5124-B63A-CA40D34CA23C")]
unsafe trait IMicrosoftDispatcherQueueStatics: IUnknown {
    unsafe fn GetIids(&self, count: *mut u32, iids: *mut *mut c_void) -> HRESULT;
    unsafe fn GetRuntimeClassName(&self, name: *mut *mut u16) -> HRESULT;
    unsafe fn GetTrustLevel(&self, level: *mut i32) -> HRESULT;
    unsafe fn GetForCurrentThread(&self, result: *mut *mut c_void) -> HRESULT;
}

pub fn current_dispatcher() -> windows::core::Result<Option<windows::core::IInspectable>> {
    use windows::core::{IInspectable, Interface, RuntimeName, factory};
    struct DispatcherQueue;
    impl RuntimeName for DispatcherQueue {
        const NAME: &'static str = "Microsoft.UI.Dispatching.DispatcherQueue";
    }
    let statics = factory::<DispatcherQueue, IMicrosoftDispatcherQueueStatics>()?;
    let mut raw = std::ptr::null_mut();
    unsafe {
        statics.GetForCurrentThread(&mut raw).ok()?;
    }
    Ok((!raw.is_null()).then(|| unsafe { IInspectable::from_raw(raw) }))
}

#[interface("F6EBF8FA-BE1C-5BF6-A467-73DA28738AE8")]
pub unsafe trait IMicrosoftDispatcherQueue: IUnknown {
    pub unsafe fn GetIids(&self, count: *mut u32, iids: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetRuntimeClassName(&self, name: *mut *mut u16) -> HRESULT;
    pub unsafe fn GetTrustLevel(&self, level: *mut i32) -> HRESULT;
    pub unsafe fn CreateTimer(&self, result: *mut *mut c_void) -> HRESULT;
    pub unsafe fn TryEnqueue(&self, callback: *mut c_void, result: *mut bool) -> HRESULT;
}

#[interface("2E0872A9-4E29-5F14-B688-FB96D5F9D5F8")]
pub unsafe trait IMicrosoftDispatcherQueueHandler: IUnknown {
    pub unsafe fn Invoke(&self) -> HRESULT;
}

#[interface("603E88E4-A338-4FFE-A457-A5CFB9CEB899")]
pub unsafe trait IWindowsDispatcherQueue: IUnknown {
    pub unsafe fn GetIids(&self, count: *mut u32, iids: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetRuntimeClassName(&self, name: *mut *mut u16) -> HRESULT;
    pub unsafe fn GetTrustLevel(&self, level: *mut i32) -> HRESULT;
    pub unsafe fn CreateTimer(&self, result: *mut *mut c_void) -> HRESULT;
    pub unsafe fn TryEnqueue(&self, callback: *mut c_void, result: *mut bool) -> HRESULT;
}

#[interface("DFA2DC9C-1A2D-4917-98F2-939AF1D6E0C8")]
pub unsafe trait IWindowsDispatcherQueueHandler: IUnknown {
    pub unsafe fn Invoke(&self) -> HRESULT;
}

/// Читает BSTR (длина в байтах лежит в четырёх байтах перед текстом).
pub fn bstr(text: RawBstr) -> String {
    if text.is_null() {
        return String::new();
    }
    unsafe {
        let bytes = *(text as *const u32).sub(1) as usize;
        String::from_utf16_lossy(std::slice::from_raw_parts(text, bytes / 2))
    }
}

pub fn free_raw_bstr(text: RawBstr) {
    if !text.is_null() {
        unsafe { drop(BSTR::from_raw(text as *mut u16)) };
    }
}

/// Ищет индекс свойства `prop_name` на элементе `handle` через `IVisualTreeService2`,
/// а при отсутствии поддержки — через `GetPropertyValuesChain`.
pub fn find_property_index(
    service: &IVisualTreeService,
    handle: InstanceHandle,
    prop_name: &str,
) -> windows::core::Result<Option<u32>> {
    use windows::core::Interface;
    if let Ok(service2) = service.cast::<IVisualTreeService2>() {
        let wide_name: Vec<u16> = prop_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut index = 0u32;
        if unsafe { service2.GetPropertyIndex(handle, wide_name.as_ptr(), &mut index) }.is_ok() {
            return Ok(Some(index));
        }
    }
    let mut source_count = 0u32;
    let mut sources: *mut PropertyChainSource = std::ptr::null_mut();
    let mut prop_count = 0u32;
    let mut values: *mut PropertyChainValue = std::ptr::null_mut();
    let hr = unsafe {
        service.GetPropertyValuesChain(
            handle,
            &mut source_count,
            &mut sources,
            &mut prop_count,
            &mut values,
        )
    };
    let mut found = None;

    if hr.is_ok() && !values.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(values, prop_count as usize) };
        for v in slice {
            if found.is_none() && bstr(v.property_name) == prop_name {
                found = Some(v.index);
            }
            free_raw_bstr(v.type_name);
            free_raw_bstr(v.declaring_type);
            free_raw_bstr(v.value_type);
            free_raw_bstr(v.item_type);
            free_raw_bstr(v.value);
            free_raw_bstr(v.property_name);
        }
        unsafe { CoTaskMemFree(Some(values.cast())) };
    }
    if !sources.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(sources, source_count as usize) };
        for s in slice {
            free_raw_bstr(s.target_type);
            free_raw_bstr(s.name);
            free_raw_bstr(s.info.file_name);
            free_raw_bstr(s.info.hash);
        }
        unsafe { CoTaskMemFree(Some(sources.cast())) };
    }
    hr.ok()?;
    Ok(found)
}

/// Устанавливает свойство элемента по имени типа значения и строковому представлению.
pub fn set_property_value(
    service: &IVisualTreeService,
    handle: InstanceHandle,
    prop_index: u32,
    value_type: &str,
    value_str: &str,
) -> bool {
    let type_bstr = BSTR::from(value_type);
    let val_bstr = BSTR::from(value_str);
    let mut val_handle: InstanceHandle = 0;
    let hr =
        unsafe { service.CreateInstance(type_bstr.as_ptr(), val_bstr.as_ptr(), &mut val_handle) };
    if hr.is_err() || val_handle == 0 {
        return false;
    }
    unsafe { service.SetProperty(handle, val_handle, prop_index) }.is_ok()
}

pub fn format_argb(argb: u32) -> String {
    format!("#{argb:08X}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    /// Размеры и смещения должны совпадать с MIDL-структурами из xamlOM.h на x64.
    #[test]
    fn struct_layouts_match_the_midl_definitions() {
        assert_eq!(size_of::<SourceInfo>(), 32);
        assert_eq!(size_of::<ParentChildRelation>(), 24);
        assert_eq!(offset_of!(ParentChildRelation, index), 16);
        assert_eq!(size_of::<VisualElement>(), 64);
        assert_eq!(offset_of!(VisualElement, source), 8);
        assert_eq!(offset_of!(VisualElement, type_name), 40);
        assert_eq!(offset_of!(VisualElement, name), 48);
        assert_eq!(offset_of!(VisualElement, children), 56);
        assert_eq!(size_of::<PropertyChainSource>(), 64);
        assert_eq!(size_of::<PropertyChainValue>(), 80);
        assert_eq!(offset_of!(PropertyChainValue, overridden), 48);
        assert_eq!(offset_of!(PropertyChainValue, metadata_bits), 56);
        assert_eq!(offset_of!(PropertyChainValue, property_name), 64);
        assert_eq!(offset_of!(PropertyChainValue, chain_index), 72);
        assert_eq!(align_of::<VisualElement>(), 8);
    }

    #[test]
    fn bstr_reads_the_length_prefix() {
        let text = windows::core::BSTR::from("Rectangle Тест");
        assert_eq!(bstr(text.as_ptr()), "Rectangle Тест");
        assert_eq!(bstr(std::ptr::null()), "");
    }

    #[test]
    fn dispatcher_queue_iids_match_winrt_definitions() {
        use windows::core::{GUID, Interface};
        assert_eq!(
            IMicrosoftDispatcherQueueStatics::IID,
            GUID::from_u128(0xcd3382ea_a455_5124_b63a_ca40d34ca23c)
        );
        assert_eq!(
            IMicrosoftDispatcherQueue::IID,
            GUID::from_u128(0xf6ebf8fa_be1c_5bf6_a467_73da28738ae8)
        );
        assert_eq!(
            IMicrosoftDispatcherQueueHandler::IID,
            GUID::from_u128(0x2e0872a9_4e29_5f14_b688_fb96d5f9d5f8)
        );
        assert_eq!(
            IWindowsDispatcherQueue::IID,
            GUID::from_u128(0x603e88e4_a338_4ffe_a457_a5cfb9ceb899)
        );
        assert_eq!(
            IWindowsDispatcherQueueHandler::IID,
            GUID::from_u128(0xdfa2dc9c_1a2d_4917_98f2_939af1d6e0c8)
        );
    }
}
